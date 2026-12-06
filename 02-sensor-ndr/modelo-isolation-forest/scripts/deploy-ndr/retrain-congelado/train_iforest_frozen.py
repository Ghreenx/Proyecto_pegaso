#!/usr/bin/env python3
"""
PEGASO — Reentrenamiento CONGELADO del Isolation Forest (Fase 5, 2026-11-01).

A diferencia del pipeline operativo (ndr/build_features.py lee solo el conn.log vigente), este script
entrena UNA vez con un RANGO DE FECHAS FIJO leyendo los conn.log ARCHIVADOS de Zeek, excluye las ventanas
de pruebas conocidas, y deja el modelo congelado para toda la evaluación, junto con sus metadatos y un
reporte de la proporción de ventanas anómalas por host.

Mismos hiperparámetros y las MISMAS 16 características que el modelo operativo (ndr/train_iforest.py y
ndr/build_features.py). La lógica de características está copiada de build_features.py a propósito, para que
el modelo congelado sea idéntico al operativo salvo por el conjunto de entrenamiento; si build_features.py
cambia, hay que reflejarlo aquí.

Uso (en el sensor, dentro del contenedor/host con scikit-learn):
  python3 train_iforest_frozen.py --from 2026-10-01 --to 2026-10-14 \
      --logs-dir /opt/zeek/logs --exclude ventanas_prueba.csv --out-dir /opt/ndr/congelado

No escribe en PostgreSQL ni toca el modelo operativo. Solo lee los logs y escribe en --out-dir.
"""
import argparse
import csv
import datetime as dt
import glob
import gzip
import hashlib
import ipaddress
import json
import os
from collections import defaultdict

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

# --------------------------------------------------------------------- redes y zonas (copiado de build_features.py)
P5_NETS = [ipaddress.ip_network(n) for n in
           ("RED-INT-A/24", "RED-INT-B/24", "RED-INT-C/24",
            "RED-INT-D/24", "RED-INT-E/24", "RED-INT-F/24")]
P14_NETS = [ipaddress.ip_network(n) for n in ("RED-INT-G/22", "RED-PORTAL/24")]
ALL_INTERNAL_NETS = P5_NETS + P14_NETS
VPN_HOSTS = {"IP-ESPECIAL"}

# Las 16 características del modelo operativo, en el mismo orden (ndr/train_iforest.py).
FEATURES = [
    "connection_count",
    "unique_dst_ips", "unique_dst_ports",
    "unique_p5_dst_ips", "unique_external_dst_ips",
    "p5_connections", "external_connections",
    "tcp_s0_count", "p5_tcp_s0_count",
    "unique_p5_s0_dst_ips", "unique_p5_s0_dst_ports",
    "external_tcp_s0_count",
    "bytes_out", "bytes_in", "packets_out", "packets_in",
]


def classify_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if ip in VPN_HOSTS:
        return "vpn"
    if any(addr in net for net in P5_NETS):
        return "p5"
    if any(addr in net for net in P14_NETS):
        return "p14"
    return "external"


def is_noise_destination(ip):
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_multicast or str(addr) == "255.255.255.255":
            return True
        for net in ALL_INTERNAL_NETS:
            if addr.version == net.version and addr == net.broadcast_address:
                return True
        return False
    except ValueError:
        return True


def bucket_5m(ts):
    d = dt.datetime.fromtimestamp(float(ts), dt.timezone.utc)
    return d.replace(minute=d.minute - (d.minute % 5), second=0, microsecond=0)


def new_stat():
    return {
        "connection_count": 0,
        "dst_ips": set(), "dst_ports": set(),
        "p5_dst_ips": set(), "external_dst_ips": set(),
        "p5_connections": 0, "external_connections": 0,
        "tcp_s0_count": 0, "p5_tcp_s0_count": 0,
        "p5_s0_dst_ips": set(), "p5_s0_dst_ports": set(),
        "external_tcp_s0_count": 0,
        "bytes_out": 0, "bytes_in": 0, "packets_out": 0, "packets_in": 0,
    }


def feature_vector(s):
    return [
        s["connection_count"],
        len(s["dst_ips"]), len(s["dst_ports"]),
        len(s["p5_dst_ips"]), len(s["external_dst_ips"]),
        s["p5_connections"], s["external_connections"],
        s["tcp_s0_count"], s["p5_tcp_s0_count"],
        len(s["p5_s0_dst_ips"]), len(s["p5_s0_dst_ports"]),
        s["external_tcp_s0_count"],
        s["bytes_out"], s["bytes_in"], s["packets_out"], s["packets_in"],
    ]


def iter_conn_files(logs_dir, d_from, d_to):
    """conn.log archivados de Zeek por carpeta de día (incluye los .gz)."""
    day = d_from
    while day <= d_to:
        folder = os.path.join(logs_dir, day.isoformat())
        for path in sorted(glob.glob(os.path.join(folder, "conn*.log*"))):
            yield path
        day += dt.timedelta(days=1)


def open_log(path):
    return gzip.open(path, "rt") if path.endswith(".gz") else open(path, "r")


def load_exclusions(path):
    """CSV src_ip,start,end (UTC ISO). Devuelve dict src_ip -> lista de (start, end)."""
    ex = defaultdict(list)
    if not path:
        return ex
    with open(path, newline="") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        for row in reader:
            if len(row) < 3 or not row[0].strip():
                continue
            src = row[0].strip()
            start = dt.datetime.fromisoformat(row[1].strip())
            end = dt.datetime.fromisoformat(row[2].strip())
            ex[src].append((start, end))
    return ex


def excluded(ex, src, window):
    for start, end in ex.get(src, ()):
        if start <= window <= end:
            return True
    return False


def main():
    ap = argparse.ArgumentParser(description="Reentrenamiento congelado del Isolation Forest (rango fijo).")
    ap.add_argument("--from", dest="d_from", required=True, help="fecha inicial YYYY-MM-DD (UTC)")
    ap.add_argument("--to", dest="d_to", required=True, help="fecha final YYYY-MM-DD (UTC), incluida")
    ap.add_argument("--logs-dir", default="/opt/zeek/logs", help="carpeta de logs de Zeek (con subcarpetas por día)")
    ap.add_argument("--exclude", default="", help="CSV de ventanas de prueba a excluir (src_ip,start,end)")
    ap.add_argument("--out-dir", default="/opt/ndr/congelado", help="carpeta de salida")
    args = ap.parse_args()

    d_from = dt.date.fromisoformat(args.d_from)
    d_to = dt.date.fromisoformat(args.d_to)
    if d_to < d_from:
        raise SystemExit("ERROR: --to es anterior a --from")
    os.makedirs(args.out_dir, exist_ok=True)
    ex = load_exclusions(args.exclude)

    # rango de ventanas aceptadas (por fecha UTC del inicio de ventana)
    start_limit = dt.datetime.combine(d_from, dt.time.min, dt.timezone.utc)
    end_limit = dt.datetime.combine(d_to, dt.time.max, dt.timezone.utc)

    stats = defaultdict(new_stat)
    files = list(iter_conn_files(args.logs_dir, d_from, d_to))
    if not files:
        raise SystemExit(f"ERROR: no se encontraron conn.log en {args.logs_dir} entre {d_from} y {d_to}")

    lines = 0
    for path in files:
        with open_log(path) as f:
            for line in f:
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                src, dst, ts = e.get("id.orig_h"), e.get("id.resp_h"), e.get("ts")
                if not src or not dst or ts is None or is_noise_destination(dst):
                    continue
                window = bucket_5m(ts)
                if window < start_limit or window > end_limit:
                    continue
                lines += 1
                s = stats[(window, src)]
                s["connection_count"] += 1
                s["dst_ips"].add(dst)
                dst_port = e.get("id.resp_p")
                if dst_port is not None:
                    s["dst_ports"].add(dst_port)
                zone = classify_ip(dst)
                if zone == "p5":
                    s["p5_connections"] += 1
                    s["p5_dst_ips"].add(dst)
                elif zone == "external":
                    s["external_connections"] += 1
                    s["external_dst_ips"].add(dst)
                if e.get("proto") == "tcp" and e.get("conn_state") == "S0":
                    s["tcp_s0_count"] += 1
                    if zone == "p5":
                        s["p5_tcp_s0_count"] += 1
                        s["p5_s0_dst_ips"].add(dst)
                        if dst_port is not None:
                            s["p5_s0_dst_ports"].add(dst_port)
                    elif zone == "external":
                        s["external_tcp_s0_count"] += 1
                s["bytes_out"] += int(e.get("orig_ip_bytes", 0) or 0)
                s["bytes_in"] += int(e.get("resp_ip_bytes", 0) or 0)
                s["packets_out"] += int(e.get("orig_pkts", 0) or 0)
                s["packets_in"] += int(e.get("resp_pkts", 0) or 0)

    # solo comportamiento originado en P5 (como el modelo operativo); excluye ventanas de prueba
    rows, X, hosts = [], [], []
    n_excluded = 0
    for (window, src), s in stats.items():
        if classify_ip(src) != "p5":
            continue
        if excluded(ex, src, window):
            n_excluded += 1
            continue
        rows.append((window, src))
        X.append(feature_vector(s))
        hosts.append(src)

    if len(X) < 10:
        raise SystemExit(f"ERROR: muy pocas ventanas P5 para entrenar: {len(X)}")

    X = np.array(X, dtype=float)
    model = IsolationForest(n_estimators=200, contamination="auto", random_state=42, n_jobs=-1)
    model.fit(X)
    predictions = model.predict(X)   # -1 = anomalía

    tag = f"{d_from.isoformat()}_{d_to.isoformat()}"
    model_path = os.path.join(args.out_dir, f"isolation_forest_p5_frozen_{tag}.joblib")
    joblib.dump({"model": model, "features": FEATURES}, model_path)
    with open(model_path, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()

    # reporte por host: proporción de ventanas anómalas
    per_host = defaultdict(lambda: [0, 0])   # host -> [total, anomalas]
    for host, pred in zip(hosts, predictions):
        per_host[host][0] += 1
        if pred == -1:
            per_host[host][1] += 1
    report_rows = sorted(([h, t, a, round(a / t, 4)] for h, (t, a) in per_host.items()),
                         key=lambda r: (-r[3], -r[1]))
    report_csv = os.path.join(args.out_dir, f"anomalias_por_host_{tag}.csv")
    with open(report_csv, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["host", "ventanas", "ventanas_anomalas", "proporcion"])
        w.writerows(report_rows)

    metadata = {
        "model_id": f"isolation_forest_p5_frozen_{tag}",
        "frozen": True,
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "training_range_utc": {"from": d_from.isoformat(), "to": d_to.isoformat()},
        "scope": {"zone": "p5", "window_minutes": 5},
        "n_windows_trained": len(X),
        "n_windows_excluded": n_excluded,
        "exclusion_rule": "Ventanas (host, hora) de episodios con disposition=actividad_autorizada o "
                          "etiqueta synthetic, exportadas de PostgreSQL (exportar_ventanas_prueba.sql).",
        "conn_log_files": len(files),
        "conn_lines_used": lines,
        "features": FEATURES,
        "feature_count": len(FEATURES),
        "hyperparameters": {"n_estimators": 200, "contamination": "auto", "random_state": 42, "max_samples": "auto"},
        "sklearn_version": sklearn.__version__,
        "model_file": os.path.basename(model_path),
        "model_sha256": sha,
        "anomaly_report": os.path.basename(report_csv),
    }
    meta_path = os.path.join(args.out_dir, f"metadata_{tag}.json")
    with open(meta_path, "w") as f:
        json.dump(metadata, f, indent=2, ensure_ascii=False)
        f.write("\n")

    anomalous = int((predictions == -1).sum())
    print("ISOLATION FOREST CONGELADO")
    print("==========================")
    print(f"Rango            : {d_from} a {d_to} (UTC)")
    print(f"Archivos conn.log: {len(files)}")
    print(f"Ventanas P5      : {len(X)} (excluidas por prueba: {n_excluded})")
    print(f"Anomalías        : {anomalous} ({round(100 * anomalous / len(X), 1)} %)")
    print(f"scikit-learn     : {sklearn.__version__}")
    print(f"Modelo           : {model_path}")
    print(f"sha256           : {sha}")
    print(f"Metadatos        : {meta_path}")
    print(f"Reporte por host : {report_csv}")


if __name__ == "__main__":
    main()
