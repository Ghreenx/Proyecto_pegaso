import json
import gzip
import glob
from datetime import datetime, timedelta

EVIDENCE_FILE = "/opt/ndr/semantic_evidence.jsonl"
TI_FILE = "/opt/ndr/ti_enriched.json"

CURRENT_CONN = "/opt/zeek/logs/current/conn.log"
ARCHIVED_PATTERN = "/opt/zeek/logs/*/conn.*.log.gz"

OUTPUT = "/opt/ndr/evidence_with_ti.jsonl"


# ============================================================
# CARGAR THREAT INTELLIGENCE
# ============================================================

with open(TI_FILE) as f:
    ti_rows = json.load(f)

ti_lookup = {}

for row in ti_rows:
    ip = row.get("ip")

    if not ip:
        continue

    ti = row.get("threat_intel", {})

    ti_lookup[ip] = {
        "provider": ti.get("provider"),
        "abuse_confidence_score":
            int(ti.get("abuse_confidence_score") or 0),
        "total_reports":
            int(ti.get("total_reports") or 0),
        "distinct_users":
            int(ti.get("distinct_users") or 0),
        "last_reported_at":
            ti.get("last_reported_at"),
        "country_code":
            ti.get("country_code"),
        "usage_type":
            ti.get("usage_type"),
        "isp":
            ti.get("isp"),
        "domain":
            ti.get("domain")
    }


# ============================================================
# CARGAR EVIDENCIAS
# ============================================================

evidences = []

with open(EVIDENCE_FILE) as f:
    for line in f:
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue

        start = datetime.fromisoformat(
            e["window_start"].replace("Z", "+00:00")
        )

        e["_start"] = start
        e["_end"] = start + timedelta(minutes=5)
        e["_ti_destinations"] = {}

        evidences.append(e)


if not evidences:
    raise SystemExit("ERROR: No hay evidencias cargadas.")


GLOBAL_START = min(e["_start"] for e in evidences)
GLOBAL_END = max(e["_end"] for e in evidences)

TZ = evidences[0]["_start"].tzinfo


# ============================================================
# FUNCION PARA PROCESAR UNA LINEA CONN.LOG
# ============================================================

def process_line(line):

    try:
        c = json.loads(line)
    except json.JSONDecodeError:
        return

    src = c.get("id.orig_h")
    dst = c.get("id.resp_h")
    ts = c.get("ts")

    if not src or not dst or ts is None:
        return

    # Solo nos interesan destinos con TI disponible
    if dst not in ti_lookup:
        return

    dt = datetime.fromtimestamp(
        float(ts),
        tz=TZ
    )

    # Descartar rápidamente todo lo que esté fuera
    # del rango temporal de nuestras evidencias
    if not (GLOBAL_START <= dt < GLOBAL_END):
        return

    for e in evidences:

        if src != e.get("src_ip"):
            continue

        if not (
            e["_start"]
            <= dt
            < e["_end"]
        ):
            continue

        if dst not in e["_ti_destinations"]:

            e["_ti_destinations"][dst] = {
                "connections": 0,
                "ports": set(),
                "threat_intel":
                    ti_lookup[dst]
            }

        item = e["_ti_destinations"][dst]

        item["connections"] += 1

        port = c.get("id.resp_p")

        if port is not None:
            item["ports"].add(port)


# ============================================================
# PROCESAR LOGS HISTORICOS
# ============================================================

archived_files = sorted(
    glob.glob(ARCHIVED_PATTERN)
)

print()
print("Leyendo logs históricos:", len(archived_files))

for path in archived_files:

    try:
        with gzip.open(
            path,
            "rt",
            encoding="utf-8",
            errors="ignore"
        ) as f:

            for line in f:
                process_line(line)

    except Exception as ex:
        print("WARN:", path, ex)


# ============================================================
# PROCESAR CURRENT
# ============================================================

try:
    with open(
        CURRENT_CONN,
        encoding="utf-8",
        errors="ignore"
    ) as f:

        for line in f:
            process_line(line)

except FileNotFoundError:
    pass


# ============================================================
# GENERAR RESULTADOS
# ============================================================

with open(OUTPUT, "w") as f:

    for e in evidences:

        raw_destinations = e.pop(
            "_ti_destinations"
        )

        e.pop("_start", None)
        e.pop("_end", None)

        destinations = []

        for ip, item in raw_destinations.items():

            destinations.append({
                "ip": ip,
                "connections":
                    item["connections"],
                "ports":
                    sorted(item["ports"]),
                "threat_intel":
                    item["threat_intel"]
            })

        destinations.sort(
            key=lambda x: (
                x["threat_intel"][
                    "abuse_confidence_score"
                ],
                x["connections"]
            ),
            reverse=True
        )

        scores = [
            x["threat_intel"][
                "abuse_confidence_score"
            ]
            for x in destinations
        ]

        e["threat_intel_context"] = {
            "destination_count":
                len(destinations),

            "max_abuse_confidence_score":
                max(scores) if scores else 0,

            "destinations":
                destinations
        }

        f.write(
            json.dumps(
                e,
                separators=(",", ":")
            ) + "\n"
        )


# ============================================================
# RESUMEN
# ============================================================

print()
print("EVIDENCIAS + THREAT INTELLIGENCE")
print("================================")
print()

for e in sorted(
    evidences,
    key=lambda x: x.get(
        "anomaly_score",
        0
    ),
    reverse=True
):

    ti = e.get(
        "threat_intel_context",
        {}
    )

    print(
        f"{e['src_ip']:16} "
        f"{e['window_start']} "
        f"ANOM={e['anomaly_score']:.5f} "
        f"TI_MAX="
        f"{ti.get('max_abuse_confidence_score',0):3} "
        f"TI_DST="
        f"{ti.get('destination_count',0):3}"
    )

print()
print("Resultado:", OUTPUT)
