import json
import ipaddress
from collections import defaultdict
from datetime import datetime, timedelta

EVIDENCE = "/opt/ndr/semantic_evidence.jsonl"
CONN_LOG = "/opt/zeek/logs/current/conn.log"

OUT_JSON = "/opt/ndr/threat_intel_candidates.json"
OUT_CSV = "/opt/ndr/threat_intel_candidates.csv"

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

VPN_HOSTS = {
    "IP-ESPECIAL"
}


def is_external(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False

    if addr.is_multicast:
        return False

    if addr.is_private:
        return False

    if ip in VPN_HOSTS:
        return False

    if any(addr in n for n in P5_NETS + P14_NETS):
        return False

    return True


# ============================================================
# CARGAR VENTANAS ANÓMALAS
# ============================================================

windows = []

with open(EVIDENCE) as f:
    for line in f:
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue

        start = datetime.fromisoformat(
            e["window_start"].replace("Z", "+00:00")
        )

        windows.append({
            "src_ip": e["src_ip"],
            "start": start,
            "end": start + timedelta(minutes=5),
            "anomaly_score": float(
                e.get("anomaly_score", 0)
            )
        })


# ============================================================
# EXTRAER DESTINOS EXTERNOS RELACIONADOS
# ============================================================

candidates = defaultdict(lambda: {
    "connections": 0,
    "ports": set(),
    "windows": set(),
    "max_anomaly_score": 0.0
})


with open(CONN_LOG) as f:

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

        if not is_external(dst):
            continue

        dt = datetime.fromtimestamp(
            float(ts),
            tz=windows[0]["start"].tzinfo
        )

        for w in windows:

            if src != w["src_ip"]:
                continue

            if not (w["start"] <= dt < w["end"]):
                continue

            key = (src, dst)

            c = candidates[key]

            c["connections"] += 1

            port = e.get("id.resp_p")
            if port is not None:
                c["ports"].add(port)

            c["windows"].add(
                w["start"].isoformat()
            )

            c["max_anomaly_score"] = max(
                c["max_anomaly_score"],
                w["anomaly_score"]
            )


# ============================================================
# FORMATO FINAL
# ============================================================

result = []

for (src, dst), c in candidates.items():

    result.append({
        "src_ip": src,
        "dst_ip": dst,
        "connections": c["connections"],
        "unique_ports": sorted(c["ports"]),
        "anomalous_windows": len(c["windows"]),
        "max_anomaly_score": round(
            c["max_anomaly_score"],
            6
        ),
        "threat_intel_status": "pending"
    })


result.sort(
    key=lambda x: (
        x["max_anomaly_score"],
        x["connections"]
    ),
    reverse=True
)


with open(OUT_JSON, "w") as f:
    json.dump(result, f, indent=4)


import csv

with open(OUT_CSV, "w", newline="") as f:

    writer = csv.DictWriter(
        f,
        fieldnames=[
            "src_ip",
            "dst_ip",
            "connections",
            "unique_ports",
            "anomalous_windows",
            "max_anomaly_score",
            "threat_intel_status"
        ]
    )

    writer.writeheader()

    for r in result:

        row = dict(r)
        row["unique_ports"] = ",".join(
            str(p) for p in r["unique_ports"]
        )

        writer.writerow(row)


print()
print("CANDIDATOS THREAT INTELLIGENCE")
print("==============================")
print(f"Relaciones únicas : {len(result)}")
print(f"JSON              : {OUT_JSON}")
print(f"CSV               : {OUT_CSV}")
print()

print(
    f"{'SRC':16} "
    f"{'DST':16} "
    f"{'CONN':6} "
    f"{'WIN':4} "
    f"{'ANOM':8} "
    f"PORTS"
)

print("-" * 85)

for r in result[:20]:

    ports = ",".join(
        str(x) for x in r["unique_ports"]
    )

    print(
        f"{r['src_ip']:16} "
        f"{r['dst_ip']:16} "
        f"{r['connections']:<6} "
        f"{r['anomalous_windows']:<4} "
        f"{r['max_anomaly_score']:<8.5f} "
        f"{ports}"
    )
