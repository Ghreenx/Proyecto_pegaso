import json
import csv
from collections import defaultdict

INPUT = "/opt/ndr/threat_intel_candidates.json"

OUT_JSON = "/opt/ndr/ti_unique_ips.json"
OUT_CSV = "/opt/ndr/ti_unique_ips.csv"


agg = defaultdict(lambda: {
    "sources": set(),
    "total_connections": 0,
    "ports": set(),
    "anomalous_windows": 0,
    "max_anomaly_score": 0.0,
})


with open(INPUT) as f:
    rows = json.load(f)


for row in rows:

    dst = row.get("dst_ip")

    if not dst:
        continue

    a = agg[dst]

    a["sources"].add(
        row.get("src_ip")
    )

    a["total_connections"] += int(
        row.get("connections", 0)
    )

    for port in row.get(
        "unique_ports", []
    ):
        a["ports"].add(port)

    a["anomalous_windows"] += int(
        row.get("anomalous_windows", 0)
    )

    a["max_anomaly_score"] = max(
        a["max_anomaly_score"],
        float(
            row.get(
                "max_anomaly_score",
                0
            )
        )
    )


result = []

for ip, a in agg.items():

    result.append({
        "ip": ip,

        "source_hosts": sorted(
            x for x in a["sources"]
            if x
        ),

        "source_host_count":
            len(a["sources"]),

        "total_connections":
            a["total_connections"],

        "ports":
            sorted(a["ports"]),

        "anomalous_windows":
            a["anomalous_windows"],

        "max_anomaly_score":
            round(
                a["max_anomaly_score"],
                6
            ),

        "threat_intel_status":
            "pending"
    })


result.sort(
    key=lambda x: (
        x["max_anomaly_score"],
        x["total_connections"]
    ),
    reverse=True
)


with open(OUT_JSON, "w") as f:
    json.dump(
        result,
        f,
        indent=4
    )


with open(
    OUT_CSV,
    "w",
    newline=""
) as f:

    writer = csv.DictWriter(
        f,
        fieldnames=[
            "ip",
            "source_hosts",
            "source_host_count",
            "total_connections",
            "ports",
            "anomalous_windows",
            "max_anomaly_score",
            "threat_intel_status"
        ]
    )

    writer.writeheader()

    for r in result:

        row = dict(r)

        row["source_hosts"] = ",".join(
            r["source_hosts"]
        )

        row["ports"] = ",".join(
            str(p)
            for p in r["ports"]
        )

        writer.writerow(row)


print()
print("DESTINOS TI UNICOS")
print("==================")
print(
    "Relaciones originales :",
    len(rows)
)
print(
    "IPs externas unicas    :",
    len(result)
)
print("JSON:", OUT_JSON)
print("CSV :", OUT_CSV)
print()

print(
    f"{'IP':16} "
    f"{'HOSTS':6} "
    f"{'CONN':6} "
    f"{'WIN':5} "
    f"{'ANOM':8} "
    f"PORTS"
)

print("-" * 75)

for r in result[:20]:

    ports = ",".join(
        str(p)
        for p in r["ports"]
    )

    print(
        f"{r['ip']:16} "
        f"{r['source_host_count']:<6} "
        f"{r['total_connections']:<6} "
        f"{r['anomalous_windows']:<5} "
        f"{r['max_anomaly_score']:<8.5f} "
        f"{ports}"
    )
