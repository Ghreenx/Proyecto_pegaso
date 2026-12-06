#!/usr/bin/env python3

import json
import csv
import ipaddress

from collections import defaultdict
from datetime import datetime, timezone, timedelta


LOG = "/opt/ndr/conn_longflow_test_snapshot.jsonl"
OUT = "/opt/ndr/features_5m_v02_replay.csv"


# ============================================================
# REDES
# ============================================================

P5_NETS = [
    ipaddress.ip_network("RED-INT-A/24"),
    ipaddress.ip_network("RED-INT-B/24"),
    ipaddress.ip_network("RED-INT-C/24"),
    ipaddress.ip_network("RED-INT-D/24"),
    ipaddress.ip_network("RED-INT-E/24"),
    ipaddress.ip_network("RED-INT-F/24"),
]

P14_NETS = [
    ipaddress.ip_network("RED-INT-G/22"),
    ipaddress.ip_network("RED-PORTAL/24"),
]

ALL_INTERNAL_NETS = P5_NETS + P14_NETS

VPN_HOSTS = {
    "IP-ESPECIAL"
}


# ============================================================
# FUNCIONES
# ============================================================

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

        if addr.is_multicast:
            return True

        if str(addr) == "255.255.255.255":
            return True

        for net in ALL_INTERNAL_NETS:
            if (
                addr.version == net.version
                and addr == net.broadcast_address
            ):
                return True

        return False

    except ValueError:
        return True


def bucket_5m_dt(ts):
    dt = datetime.fromtimestamp(
        float(ts),
        timezone.utc
    )

    minute = dt.minute - (dt.minute % 5)

    return dt.replace(
        minute=minute,
        second=0,
        microsecond=0
    )


def numeric_int(value):
    try:
        return int(value or 0)
    except (ValueError, TypeError):
        return 0


def numeric_float(value):
    try:
        return float(value or 0)
    except (ValueError, TypeError):
        return 0.0


# ============================================================
# FEATURES
# ============================================================

stats = defaultdict(lambda: {

    # Total
    "connection_count": 0,

    # Destinos generales
    "dst_ips": set(),
    "dst_ports": set(),

    # Destinos únicos por zona
    "p5_dst_ips": set(),
    "p14_dst_ips": set(),
    "vpn_dst_ips": set(),
    "external_dst_ips": set(),

    # Conexiones por zona
    "p5_connections": 0,
    "p14_connections": 0,
    "vpn_connections": 0,
    "external_connections": 0,

    # TCP sin respuesta observada
    "tcp_s0_count": 0,

    # S0 hacia P5
    "p5_tcp_s0_count": 0,
    "p5_s0_dst_ips": set(),
    "p5_s0_dst_ports": set(),

    # S0 hacia P14
    "p14_tcp_s0_count": 0,
    "p14_s0_dst_ips": set(),
    "p14_s0_dst_ports": set(),

    # S0 hacia VPN
    "vpn_tcp_s0_count": 0,

    # S0 hacia Internet
    "external_tcp_s0_count": 0,

    # ========================================================
    # VOLUMEN TEMPORALMENTE SEGURO
    #
    # Solo conexiones cuyo inicio y fin estén dentro
    # de la misma ventana de 5 minutos.
    # ========================================================

    "bytes_out": 0,
    "bytes_in": 0,
    "packets_out": 0,
    "packets_in": 0,

    # Diagnóstico
    "contained_connection_count": 0,
    "cross_window_connection_count": 0,

    "cross_window_bytes_out": 0,
    "cross_window_bytes_in": 0,

    "cross_window_packets_out": 0,
    "cross_window_packets_in": 0,

    "max_connection_duration": 0.0,
    "max_cross_window_duration": 0.0,
})


# ============================================================
# PROCESAR CONN.LOG
# ============================================================

with open(LOG, "r") as f:

    for line in f:

        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue

        src = e.get("id.orig_h")
        dst = e.get("id.resp_h")
        ts = e.get("ts")

        if not src or not dst or ts is None:
            continue

        if is_noise_destination(dst):
            continue

        try:
            start_ts = float(ts)
        except (ValueError, TypeError):
            continue

        start_dt = bucket_5m_dt(start_ts)
        bucket_end_dt = start_dt + timedelta(minutes=5)

        key = (
            start_dt.isoformat(),
            src
        )

        s = stats[key]


        # ----------------------------------------------------
        # GENERAL
        # ----------------------------------------------------

        s["connection_count"] += 1
        s["dst_ips"].add(dst)

        dst_port = e.get("id.resp_p")

        if dst_port is not None:
            s["dst_ports"].add(dst_port)


        # ----------------------------------------------------
        # ZONA DE DESTINO
        # ----------------------------------------------------

        dst_zone = classify_ip(dst)

        if dst_zone == "p5":
            s["p5_connections"] += 1
            s["p5_dst_ips"].add(dst)

        elif dst_zone == "p14":
            s["p14_connections"] += 1
            s["p14_dst_ips"].add(dst)

        elif dst_zone == "vpn":
            s["vpn_connections"] += 1
            s["vpn_dst_ips"].add(dst)

        else:
            s["external_connections"] += 1
            s["external_dst_ips"].add(dst)


        # ----------------------------------------------------
        # TCP S0
        # ----------------------------------------------------

        proto = e.get("proto")
        state = e.get("conn_state")

        if proto == "tcp" and state == "S0":

            s["tcp_s0_count"] += 1

            if dst_zone == "p5":

                s["p5_tcp_s0_count"] += 1
                s["p5_s0_dst_ips"].add(dst)

                if dst_port is not None:
                    s["p5_s0_dst_ports"].add(dst_port)

            elif dst_zone == "p14":

                s["p14_tcp_s0_count"] += 1
                s["p14_s0_dst_ips"].add(dst)

                if dst_port is not None:
                    s["p14_s0_dst_ports"].add(dst_port)

            elif dst_zone == "vpn":

                s["vpn_tcp_s0_count"] += 1

            else:

                s["external_tcp_s0_count"] += 1


        # ----------------------------------------------------
        # DURACIÓN Y VOLUMEN
        # ----------------------------------------------------

        duration = max(
            0.0,
            numeric_float(
                e.get("duration")
            )
        )

        s["max_connection_duration"] = max(
            s["max_connection_duration"],
            duration
        )

        end_dt = datetime.fromtimestamp(
            start_ts + duration,
            timezone.utc
        )

        bytes_out = numeric_int(
            e.get("orig_ip_bytes")
        )

        bytes_in = numeric_int(
            e.get("resp_ip_bytes")
        )

        packets_out = numeric_int(
            e.get("orig_pkts")
        )

        packets_in = numeric_int(
            e.get("resp_pkts")
        )


        # ----------------------------------------------------
        # CONEXIÓN CONTENIDA EN LA MISMA VENTANA
        # ----------------------------------------------------

        if end_dt <= bucket_end_dt:

            s["contained_connection_count"] += 1

            s["bytes_out"] += bytes_out
            s["bytes_in"] += bytes_in

            s["packets_out"] += packets_out
            s["packets_in"] += packets_in


        # ----------------------------------------------------
        # CONEXIÓN QUE CRUZA LA FRONTERA DE LA VENTANA
        #
        # No podemos repartir sus contadores acumulados
        # correctamente sin telemetría periódica.
        # Por tanto no se atribuyen al volumen de esta ventana.
        # ----------------------------------------------------

        else:

            s["cross_window_connection_count"] += 1

            s["cross_window_bytes_out"] += bytes_out
            s["cross_window_bytes_in"] += bytes_in

            s["cross_window_packets_out"] += packets_out
            s["cross_window_packets_in"] += packets_in

            s["max_cross_window_duration"] = max(
                s["max_cross_window_duration"],
                duration
            )


# ============================================================
# EXCLUIR VENTANA ACTUAL INCOMPLETA
# ============================================================

now = datetime.now(timezone.utc)

current_bucket = now.replace(
    minute=now.minute - (now.minute % 5),
    second=0,
    microsecond=0
)

completed_stats = []

for (window, src), s in stats.items():

    try:
        window_dt = datetime.fromisoformat(window)
    except ValueError:
        continue

    if window_dt < current_bucket:
        completed_stats.append(
            ((window, src), s)
        )


# ============================================================
# GENERAR CSV CANDIDATO
# ============================================================

with open(OUT, "w", newline="") as f:

    writer = csv.writer(f)

    writer.writerow([
        "window_start",
        "src_ip",
        "src_zone",

        "connection_count",

        "unique_dst_ips",
        "unique_dst_ports",

        "unique_p5_dst_ips",
        "unique_p14_dst_ips",
        "unique_vpn_dst_ips",
        "unique_external_dst_ips",

        "p5_connections",
        "p14_connections",
        "vpn_connections",
        "external_connections",

        "tcp_s0_count",

        "p5_tcp_s0_count",
        "unique_p5_s0_dst_ips",
        "unique_p5_s0_dst_ports",

        "p14_tcp_s0_count",
        "unique_p14_s0_dst_ips",
        "unique_p14_s0_dst_ports",

        "vpn_tcp_s0_count",
        "external_tcp_s0_count",

        # Las mismas cuatro features del modelo,
        # pero temporalmente consistentes.
        "bytes_out",
        "bytes_in",
        "packets_out",
        "packets_in",

        # Diagnóstico adicional.
        "contained_connection_count",
        "cross_window_connection_count",

        "cross_window_bytes_out",
        "cross_window_bytes_in",

        "cross_window_packets_out",
        "cross_window_packets_in",

        "max_connection_duration",
        "max_cross_window_duration",
    ])

    for (window, src), s in sorted(completed_stats):

        writer.writerow([
            window,
            src,
            classify_ip(src),

            s["connection_count"],

            len(s["dst_ips"]),
            len(s["dst_ports"]),

            len(s["p5_dst_ips"]),
            len(s["p14_dst_ips"]),
            len(s["vpn_dst_ips"]),
            len(s["external_dst_ips"]),

            s["p5_connections"],
            s["p14_connections"],
            s["vpn_connections"],
            s["external_connections"],

            s["tcp_s0_count"],

            s["p5_tcp_s0_count"],
            len(s["p5_s0_dst_ips"]),
            len(s["p5_s0_dst_ports"]),

            s["p14_tcp_s0_count"],
            len(s["p14_s0_dst_ips"]),
            len(s["p14_s0_dst_ports"]),

            s["vpn_tcp_s0_count"],
            s["external_tcp_s0_count"],

            s["bytes_out"],
            s["bytes_in"],
            s["packets_out"],
            s["packets_in"],

            s["contained_connection_count"],
            s["cross_window_connection_count"],

            s["cross_window_bytes_out"],
            s["cross_window_bytes_in"],

            s["cross_window_packets_out"],
            s["cross_window_packets_in"],

            round(
                s["max_connection_duration"],
                6
            ),

            round(
                s["max_cross_window_duration"],
                6
            ),
        ])


# ============================================================
# RESUMEN
# ============================================================

affected_windows = [
    (window, src, s)
    for (window, src), s
    in completed_stats
    if s["cross_window_connection_count"] > 0
]

cross_connections = sum(
    s["cross_window_connection_count"]
    for _, _, s in affected_windows
)

omitted_bytes_out = sum(
    s["cross_window_bytes_out"]
    for _, _, s in affected_windows
)

omitted_bytes_in = sum(
    s["cross_window_bytes_in"]
    for _, _, s in affected_windows
)

print()
print("FEATURE BUILDER V0.2 - CANDIDATO")
print("================================")
print(f"Salida                    : {OUT}")
print(f"Ventanas completas        : {len(completed_stats)}")
print(f"Ventanas con flujo cruzado: {len(affected_windows)}")
print(f"Conexiones entre ventanas : {cross_connections}")
print(f"Bytes OUT no atribuibles  : {omitted_bytes_out}")
print(f"Bytes IN no atribuibles   : {omitted_bytes_in}")
print()

print("TOP 10 VENTANAS CON MAYOR DURACION CRUZADA")
print("===========================================")

for window, src, s in sorted(
    affected_windows,
    key=lambda x: x[2]["max_cross_window_duration"],
    reverse=True
)[:10]:

    print(
        f"{window}  "
        f"{src:15}  "
        f"cross={s['cross_window_connection_count']:3}  "
        f"max={s['max_cross_window_duration']/3600:8.2f}h  "
        f"omit_out={s['cross_window_bytes_out']}  "
        f"omit_in={s['cross_window_bytes_in']}"
    )

