import json
import csv
import ipaddress
from collections import defaultdict
from datetime import datetime, timezone

LOG = "/opt/ndr/conn_longflow_test_snapshot.jsonl"
OUT = "/opt/ndr/features_5m_endtime_candidate.csv"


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

        # Multicast IPv4 / IPv6
        if addr.is_multicast:
            return True

        # Broadcast global IPv4
        if str(addr) == "255.255.255.255":
            return True

        # Broadcast de redes corporativas
        for net in ALL_INTERNAL_NETS:
            if addr.version == net.version and addr == net.broadcast_address:
                return True

        return False

    except ValueError:
        return True


def bucket_5m(ts):
    dt = datetime.fromtimestamp(
        float(ts),
        timezone.utc
    )

    minute = dt.minute - (dt.minute % 5)

    return dt.replace(
        minute=minute,
        second=0,
        microsecond=0
    ).isoformat()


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

    # Volumen
    "bytes_out": 0,
    "bytes_in": 0,
    "packets_out": 0,
    "packets_in": 0,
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

        # Excluir ruido de broadcast / multicast
        if is_noise_destination(dst):
            continue

        # ----------------------------------------------------
        # REFERENCIA TEMPORAL: FIN DE LA CONEXION
        # ----------------------------------------------------

        try:
            start_ts = float(ts)
        except (ValueError, TypeError):
            continue

        try:
            duration = float(
                e.get("duration", 0) or 0
            )
        except (ValueError, TypeError):
            duration = 0.0

        # Evitar duraciones negativas anómalas.
        if duration < 0:
            duration = 0.0

        end_ts = start_ts + duration

        key = (
            bucket_5m(end_ts),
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
        # VOLUMEN
        # ----------------------------------------------------

        s["bytes_out"] += int(
            e.get("orig_ip_bytes", 0) or 0
        )

        s["bytes_in"] += int(
            e.get("resp_ip_bytes", 0) or 0
        )

        s["packets_out"] += int(
            e.get("orig_pkts", 0) or 0
        )

        s["packets_in"] += int(
            e.get("resp_pkts", 0) or 0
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

    # Solo procesar ventanas de 5 minutos ya cerradas.
    # Esto evita generar evidencia a partir de una ventana parcial.
    if window_dt < current_bucket:
        completed_stats.append(
            ((window, src), s)
        )


# ============================================================
# GENERAR CSV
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

        "bytes_out",
        "bytes_in",

        "packets_out",
        "packets_in"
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
            s["packets_in"]
        ])


print(f"Generado: {OUT}")
print(f"Registros completos: {len(completed_stats)}")
print(f"Ventanas incompletas omitidas: {len(stats) - len(completed_stats)}")
