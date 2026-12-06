#!/usr/bin/env python3
"""PEGASO · Informe 8 · TAREA 3 — Sensibilidad del Isolation Forest a sus parámetros.

FUERA DE PRODUCCIÓN y SIN tocar el modelo congelado: entrena VARIANTES con las MISMAS 16
características, ventanas de 5 min y regla de exclusión del modelo vigente (la lógica de
características está copiada de train_iforest_frozen.py), variando n_estimators (100/200/300)
y la semilla (3 semillas), con max_samples='auto' como en producción. Luego PUNTÚA con la
anomalía de Liu s = -score_samples(X) sobre (a) las ventanas del periodo 9-13 nov y (b) las
ventanas de los escenarios de la 2.ª fase, aplica los umbrales 0,45/0,50/0,55 (0,50 = el
corte de contamination='auto') y reporta, por (árboles, umbral), el promedio y el rango entre
semillas de: % de ventanas atípicas del periodo, nº de grupos (host, día) con alguna atípica,
el Jaccard contra el modelo de producción, y cuántas ventanas de escenario siguen marcadas.

Uso (en el SENSOR, dentro del host/contenedor con scikit-learn, solo lectura de logs):
  python3 sensibilidad_iforest.py \
      --train-logs /opt/zeek/logs --train-from 2026-10-05 --train-to 2026-10-30 \
      --score-logs /opt/zeek/logs --score-from 2026-11-09 --score-to 2026-11-13 \
      --exclude ventanas_prueba.csv --scenarios escenarios_fase2.csv \
      --modelo-prod /opt/ndr/congelado/isolation_forest_p5_frozen_2026-10-05_2026-10-30.joblib \
      --out-dir /opt/ndr/sensibilidad

  * ventanas_prueba.csv: el MISMO CSV de exclusión del modelo congelado (src_ip,start,end UTC),
    de exportar_ventanas_prueba.sql.
  * escenarios_fase2.csv: ventanas de los escenarios inyectados (src_ip,start,end UTC); se puede
    exportar de eval.scenario_windows (migración 028) con el mismo formato.
No escribe en PostgreSQL ni toca el modelo operativo ni el congelado. Solo lee logs y escribe el reporte.
"""
import argparse
import csv
import datetime as dt
import glob
import gzip
import ipaddress
import json
import os
import statistics
from collections import defaultdict

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

# ---- redes, zonas y características: COPIADO de train_iforest_frozen.py (deben ser idénticas) ----
P5_NETS = [ipaddress.ip_network(n) for n in
           ("RED-INT-A/24", "RED-INT-B/24", "RED-INT-C/24",
            "RED-INT-D/24", "RED-INT-E/24", "RED-INT-F/24")]
P14_NETS = [ipaddress.ip_network(n) for n in ("RED-INT-G/22", "RED-PORTAL/24")]
ALL_INTERNAL_NETS = P5_NETS + P14_NETS
VPN_HOSTS = {"IP-ESPECIAL"}
FEATURES = [
    "connection_count", "unique_dst_ips", "unique_dst_ports",
    "unique_p5_dst_ips", "unique_external_dst_ips", "p5_connections", "external_connections",
    "tcp_s0_count", "p5_tcp_s0_count", "unique_p5_s0_dst_ips", "unique_p5_s0_dst_ports",
    "external_tcp_s0_count", "bytes_out", "bytes_in", "packets_out", "packets_in",
]
N_ESTIMATORS = [100, 200, 300]
SEMILLAS = [42, 7, 123]
UMBRALES = [0.45, 0.50, 0.55]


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
    return {"connection_count": 0, "dst_ips": set(), "dst_ports": set(),
            "p5_dst_ips": set(), "external_dst_ips": set(), "p5_connections": 0, "external_connections": 0,
            "tcp_s0_count": 0, "p5_tcp_s0_count": 0, "p5_s0_dst_ips": set(), "p5_s0_dst_ports": set(),
            "external_tcp_s0_count": 0, "bytes_out": 0, "bytes_in": 0, "packets_out": 0, "packets_in": 0}


def feature_vector(s):
    return [s["connection_count"], len(s["dst_ips"]), len(s["dst_ports"]),
            len(s["p5_dst_ips"]), len(s["external_dst_ips"]), s["p5_connections"], s["external_connections"],
            s["tcp_s0_count"], s["p5_tcp_s0_count"], len(s["p5_s0_dst_ips"]), len(s["p5_s0_dst_ports"]),
            s["external_tcp_s0_count"], s["bytes_out"], s["bytes_in"], s["packets_out"], s["packets_in"]]


def iter_conn_files(logs_dir, d_from, d_to):
    day = d_from
    while day <= d_to:
        folder = os.path.join(logs_dir, day.isoformat())
        for path in sorted(glob.glob(os.path.join(folder, "conn*.log*"))):
            yield path
        day += dt.timedelta(days=1)


def open_log(path):
    return gzip.open(path, "rt") if path.endswith(".gz") else open(path, "r")


def load_intervalos(path):
    """CSV src_ip,start,end (UTC ISO) -> dict src_ip -> [(start, end)]."""
    ex = defaultdict(list)
    if not path:
        return ex
    with open(path, newline="") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) < 3 or not row[0].strip():
                continue
            ex[row[0].strip()].append((dt.datetime.fromisoformat(row[1].strip()),
                                       dt.datetime.fromisoformat(row[2].strip())))
    return ex


def en_intervalo(ex, src, window):
    return any(start <= window <= end for start, end in ex.get(src, ()))


def construir_ventanas(logs_dir, d_from, d_to):
    """Devuelve stats[(window, src)] agregando los conn.log del rango (igual que el entrenador congelado)."""
    stats = defaultdict(new_stat)
    start_limit = dt.datetime.combine(d_from, dt.time.min, dt.timezone.utc)
    end_limit = dt.datetime.combine(d_to, dt.time.max, dt.timezone.utc)
    files = list(iter_conn_files(logs_dir, d_from, d_to))
    if not files:
        raise SystemExit(f"ERROR: no hay conn.log en {logs_dir} entre {d_from} y {d_to}")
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
                s["packets_in"] += int(e.get("orig_pkts", 0) or 0)
    return stats, len(files)


def matriz_p5(stats, exclusiones):
    """Filtra a comportamiento originado en P5 y (opcional) excluye ventanas de prueba. Devuelve (claves, X)."""
    claves, filas = [], []
    for (window, src), s in stats.items():
        if classify_ip(src) != "p5":
            continue
        if exclusiones is not None and en_intervalo(exclusiones, src, window):
            continue
        claves.append((window, src))
        filas.append(feature_vector(s))
    return claves, np.array(filas, dtype=float)


def jaccard(a, b):
    a, b = set(a), set(b)
    return 1.0 if not a and not b else len(a & b) / len(a | b)


def main():
    ap = argparse.ArgumentParser(description="Sensibilidad del Isolation Forest (fuera de producción).")
    ap.add_argument("--train-logs", default="/opt/zeek/logs")
    ap.add_argument("--train-from", required=True); ap.add_argument("--train-to", required=True)
    ap.add_argument("--score-logs", default="/opt/zeek/logs")
    ap.add_argument("--score-from", required=True); ap.add_argument("--score-to", required=True)
    ap.add_argument("--exclude", default="", help="CSV de ventanas de prueba (igual que el modelo congelado)")
    ap.add_argument("--scenarios", default="", help="CSV de ventanas de escenarios de la 2.ª fase (src_ip,start,end)")
    ap.add_argument("--modelo-prod", default="", help=".joblib del modelo congelado de producción (para el Jaccard)")
    ap.add_argument("--out-dir", default="/opt/ndr/sensibilidad")
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)

    print(f"scikit-learn {sklearn.__version__} · numpy {np.__version__}")
    excl = load_intervalos(a.exclude)
    escenarios = load_intervalos(a.scenarios)

    print("Agregando ventanas de ENTRENAMIENTO...", flush=True)
    st_train, nft = construir_ventanas(a.train_logs, dt.date.fromisoformat(a.train_from), dt.date.fromisoformat(a.train_to))
    claves_tr, X_tr = matriz_p5(st_train, excl)
    print(f"  entrenamiento: {len(X_tr)} ventanas P5 ({nft} conn.log)")

    print("Agregando ventanas de PUNTUACIÓN (periodo)...", flush=True)
    st_sc, nfs = construir_ventanas(a.score_logs, dt.date.fromisoformat(a.score_from), dt.date.fromisoformat(a.score_to))
    claves_sc, X_sc = matriz_p5(st_sc, None)          # al puntuar NO se excluye nada
    print(f"  periodo: {len(X_sc)} ventanas P5 ({nfs} conn.log)")

    # ventanas del periodo que pertenecen a un escenario de la 2.ª fase
    idx_escenario = [i for i, (w, src) in enumerate(claves_sc) if en_intervalo(escenarios, src, w)]
    print(f"  ventanas de escenario presentes en el periodo: {len(idx_escenario)}")

    # modelo de producción: su conjunto de ventanas marcadas (predict == -1), para el Jaccard
    marcadas_prod = None
    if a.modelo_prod and os.path.exists(a.modelo_prod):
        prod = joblib.load(a.modelo_prod)
        pm = prod["model"] if isinstance(prod, dict) and "model" in prod else prod
        marcadas_prod = {claves_sc[i] for i, p in enumerate(pm.predict(X_sc)) if p == -1}
        print(f"  modelo de producción: n_estimators={pm.n_estimators}, marca {len(marcadas_prod)} ventanas del periodo")
    else:
        print("  AVISO: sin --modelo-prod; el Jaccard contra producción saldrá vacío.")

    dias_sc = [w.date() for (w, src) in claves_sc]
    total = len(X_sc)

    # entrena todas las variantes y guarda s = -score_samples por (arboles, semilla)
    s_por = {}
    for n in N_ESTIMATORS:
        for seed in SEMILLAS:
            m = IsolationForest(n_estimators=n, contamination="auto", random_state=seed,
                                max_samples="auto", n_jobs=-1)
            m.fit(X_tr)
            s_por[(n, seed)] = -m.score_samples(X_sc)

    filas_tabla = []
    print("\n================= SENSIBILIDAD DEL ISOLATION FOREST =================")
    print(f"Entrenamiento {a.train_from}..{a.train_to} ({len(X_tr)} ventanas) · "
          f"Puntuación {a.score_from}..{a.score_to} ({total} ventanas)")
    print("Para cada (árboles, umbral): promedio [min–max] entre las 3 semillas.\n")
    cab = f"{'árboles':>7} {'umbral':>6} | {'% atípicas':>22} | {'grupos host·día':>22} | {'Jaccard vs prod':>22} | {'escenarios marcados':>22}"
    print(cab); print("-" * len(cab))
    for n in N_ESTIMATORS:
        for u in UMBRALES:
            pct, grupos, jac, esc = [], [], [], []
            for seed in SEMILLAS:
                s = s_por[(n, seed)]
                marc = [i for i in range(total) if s[i] > u]
                pct.append(100.0 * len(marc) / total if total else 0.0)
                grupos.append(len({(claves_sc[i][1], dias_sc[i]) for i in marc}))
                if marcadas_prod is not None:
                    jac.append(jaccard({claves_sc[i] for i in marc}, marcadas_prod))
                esc.append(sum(1 for i in idx_escenario if s[i] > u))

            def resumen(v):
                return f"{statistics.mean(v):6.2f} [{min(v):6.2f}–{max(v):6.2f}]"
            jtxt = resumen(jac) if jac else (" " * 10 + "·")
            esc_txt = f"{statistics.mean(esc):5.1f}/{len(idx_escenario)} [{min(esc)}–{max(esc)}]" if esc else "·"
            print(f"{n:>7} {u:>6.2f} | {resumen(pct):>22} | {resumen(grupos):>22} | {jtxt:>22} | {esc_txt:>22}")
            filas_tabla.append({"n_estimators": n, "umbral": u,
                                "pct_atipicas_media": round(statistics.mean(pct), 3),
                                "pct_atipicas_min": round(min(pct), 3), "pct_atipicas_max": round(max(pct), 3),
                                "grupos_host_dia_media": round(statistics.mean(grupos), 2),
                                "grupos_min": min(grupos), "grupos_max": max(grupos),
                                "jaccard_vs_prod_media": round(statistics.mean(jac), 4) if jac else None,
                                "escenarios_marcados_media": round(statistics.mean(esc), 2) if esc else None,
                                "escenarios_total": len(idx_escenario)})
    out = os.path.join(a.out_dir, "sensibilidad_iforest.json")
    with open(out, "w") as f:
        json.dump({"train": [a.train_from, a.train_to], "score": [a.score_from, a.score_to],
                   "n_train": len(X_tr), "n_score": total, "sklearn": sklearn.__version__,
                   "tabla": filas_tabla}, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"\nTabla completa en {out}")
    print("FICHA del modelo vigente (Anexo 13): usa  cat /opt/ndr/congelado/metadata_*.json")


if __name__ == "__main__":
    main()
