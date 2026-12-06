import json
import ipaddress
from collections import defaultdict, Counter
from datetime import datetime, timezone

LOG = "/opt/zeek/logs/current/conn.log"
OUT = "/opt/ndr/passive_inventory.json"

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

VPN_HOSTS = {"IP-ESPECIAL"}


def zone(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"

    if ip in VPN_HOSTS:
        return "vpn"

    if any(addr in n for n in P5_NETS):
        return "p5"

    if any(addr in n for n in P14_NETS):
        return "p14"

    return "external"


assets = defaultdict(lambda: {
    "first_seen": None,
    "last_seen": None,
    "connections_as_source": 0,
    "connections_as_destination": 0,
    "dst_ips": set(),
    "dst_ports": Counter(),
    "protocols": Counter(),
    "services": Counter(),
})


with open(LOG) as f:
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

        dt = datetime.fromtimestamp(
            float(ts),
            timezone.utc
        ).isoformat()

        # Solo inventariamos hosts corporativos/VPN
        for ip in (src, dst):
            if zone(ip) not in ("p5", "p14", "vpn"):
                continue

            a = assets[ip]

            if a["first_seen"] is None or dt < a["first_seen"]:
                a["first_seen"] = dt

            if a["last_seen"] is None or dt > a["last_seen"]:
                a["last_seen"] = dt

        if zone(src) in ("p5", "p14", "vpn"):
            a = assets[src]

            a["connections_as_source"] += 1
            a["dst_ips"].add(dst)

            port = e.get("id.resp_p")
            if port is not None:
                a["dst_ports"][str(port)] += 1

            proto = e.get("proto")
            if proto:
                a["protocols"][proto] += 1

            service = e.get("service")
            if service:
                a["services"][service] += 1

        if zone(dst) in ("p5", "p14", "vpn"):
            assets[dst]["connections_as_destination"] += 1


result = {}

for ip, a in assets.items():
    result[ip] = {
        "zone": zone(ip),
        "first_seen": a["first_seen"],
        "last_seen": a["last_seen"],
        "connections_as_source": a["connections_as_source"],
        "connections_as_destination": a["connections_as_destination"],
        "unique_destinations": len(a["dst_ips"]),
        "top_destination_ports": a["dst_ports"].most_common(5),
        "protocols": a["protocols"].most_common(),
        "services": a["services"].most_common(5),
    }


with open(OUT, "w") as f:
    json.dump(result, f, indent=4)


print("INVENTARIO PASIVO")
print("=================")
print("Activos observados:", len(result))
print("Archivo:", OUT)
print()

for ip, data in sorted(
    result.items(),
    key=lambda x: x[1]["connections_as_source"],
    reverse=True
)[:20]:

    print(
        f"{ip:16} "
        f"{data['zone']:4} "
        f"src={data['connections_as_source']:5} "
        f"dst={data['connections_as_destination']:5} "
        f"unique_dst={data['unique_destinations']:4}"
    )
