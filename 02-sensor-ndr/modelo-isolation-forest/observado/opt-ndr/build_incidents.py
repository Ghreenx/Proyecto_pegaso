import json
import hashlib
from datetime import datetime, timedelta

INPUT = "/opt/ndr/evidence_with_ti.jsonl"
OUTPUT = "/opt/ndr/incidents.jsonl"

WINDOW_MINUTES = 5


def incident_id(src_ip, start):
    raw = f"{src_ip}|{start.isoformat()}"
    return "inc-" + hashlib.sha256(
        raw.encode()
    ).hexdigest()[:16]


# ============================================================
# CARGAR EVIDENCIAS
# ============================================================

rows = []

with open(INPUT) as f:
    for line in f:
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue

        start = datetime.fromisoformat(
            e["window_start"].replace("Z", "+00:00")
        )

        rows.append({
            "start": start,
            "evidence": e
        })


# Ordenar por host y tiempo
rows.sort(
    key=lambda x: (
        x["evidence"]["src_ip"],
        x["start"]
    )
)


# ============================================================
# AGRUPAR VENTANAS CONSECUTIVAS DEL MISMO HOST
# ============================================================

groups = []
current = None

for item in rows:

    e = item["evidence"]
    start = item["start"]
    src_ip = e["src_ip"]

    if current is None:

        current = {
            "src_ip": src_ip,
            "items": [item]
        }

        continue

    previous = current["items"][-1]["start"]

    # Misma IP y ventana siguiente exactamente a 5 minutos
    consecutive = (
        src_ip == current["src_ip"]
        and start - previous <= timedelta(
            minutes=WINDOW_MINUTES
        )
    )

    if consecutive:
        current["items"].append(item)

    else:
        groups.append(current)

        current = {
            "src_ip": src_ip,
            "items": [item]
        }


if current:
    groups.append(current)


# ============================================================
# CREAR INCIDENTES CANDIDATOS
# ============================================================

incidents = []

for group in groups:

    items = group["items"]

    first = items[0]["start"]
    last_start = items[-1]["start"]
    last_end = last_start + timedelta(
        minutes=WINDOW_MINUTES
    )

    evidences = [
        x["evidence"]
        for x in items
    ]

    anomaly_scores = [
        float(e.get("anomaly_score", 0))
        for e in evidences
    ]

    ti_scores = [
        int(
            e.get(
                "threat_intel_context",
                {}
            ).get(
                "max_abuse_confidence_score",
                0
            )
            or 0
        )
        for e in evidences
    ]

    info_count = 0
    suspicious_count = 0
    threat_count = 0

    ti_destinations = {}

    evidence_ids = []

    for e in evidences:

        evidence_ids.append(
            e.get("evidence_id")
        )

        sem = (
            e.get("semantic_support", {})
            .get("suricata", {})
        )

        info_count += int(
            sem.get(
                "informational_count",
                0
            )
        )

        suspicious_count += int(
            sem.get(
                "suspicious_count",
                0
            )
        )

        threat_count += int(
            sem.get(
                "threat_count",
                0
            )
        )

        for dst in e.get(
            "threat_intel_context",
            {}
        ).get(
            "destinations",
            []
        ):

            ip = dst.get("ip")

            if not ip:
                continue

            score = int(
                dst.get(
                    "threat_intel",
                    {}
                ).get(
                    "abuse_confidence_score",
                    0
                )
                or 0
            )

            connections = int(
                dst.get(
                    "connections",
                    0
                )
            )

            if ip not in ti_destinations:

                ti_destinations[ip] = {
                    "max_abuse_confidence_score":
                        score,

                    "connections":
                        0,

                    "ports":
                        set()
                }

            ti_destinations[ip][
                "connections"
            ] += connections

            ti_destinations[ip][
                "max_abuse_confidence_score"
            ] = max(
                ti_destinations[ip][
                    "max_abuse_confidence_score"
                ],
                score
            )

            for port in dst.get(
                "ports",
                []
            ):
                ti_destinations[ip][
                    "ports"
                ].add(port)


    ti_list = []

    for ip, data in ti_destinations.items():

        ti_list.append({
            "ip": ip,

            "max_abuse_confidence_score":
                data[
                    "max_abuse_confidence_score"
                ],

            "connections":
                data["connections"],

            "ports":
                sorted(
                    data["ports"]
                )
        })


    ti_list.sort(
        key=lambda x: (
            x["max_abuse_confidence_score"],
            x["connections"]
        ),
        reverse=True
    )


    # Contexto del activo ya viene enriquecido
    asset_context = evidences[0].get(
        "asset_context",
        {}
    )


    incident = {

        "incident_id":
            incident_id(
                group["src_ip"],
                first
            ),

        "status":
            "candidate",

        "src_ip":
            group["src_ip"],

        "start_time":
            first.isoformat(),

        "end_time":
            last_end.isoformat(),

        "duration_minutes":
            int(
                (
                    last_end - first
                ).total_seconds()
                / 60
            ),

        "evidence_count":
            len(evidences),

        "evidence_ids":
            evidence_ids,

        "behavior": {
            "max_anomaly_score":
                max(anomaly_scores),

            "avg_anomaly_score":
                round(
                    sum(anomaly_scores)
                    / len(anomaly_scores),
                    6
                )
        },

        "suricata_support": {
            "informational":
                info_count,

            "suspicious":
                suspicious_count,

            "threat":
                threat_count
        },

        "threat_intel": {
            "max_abuse_confidence_score":
                max(ti_scores)
                if ti_scores
                else 0,

            "destinations":
                ti_list
        },

        "asset_context":
            asset_context,

        # Todavía NO calculamos prioridad ni riesgo.
        "risk_score":
            None,

        "priority":
            None
    }

    incidents.append(incident)


# ============================================================
# GUARDAR
# ============================================================

with open(OUTPUT, "w") as f:

    for incident in incidents:

        f.write(
            json.dumps(
                incident,
                separators=(",", ":")
            )
            + "\n"
        )


# ============================================================
# RESUMEN
# ============================================================

print()
print("CORRELACION TEMPORAL - INCIDENTES")
print("=================================")
print(
    f"Evidencias originales : {len(rows)}"
)
print(
    f"Incidentes candidatos : {len(incidents)}"
)
print()

print(
    f"{'IP':16} "
    f"{'MIN':4} "
    f"{'EVID':5} "
    f"{'ANOM':8} "
    f"{'TI':4} "
    f"{'INFO':5} "
    f"{'SUSP':5} "
    f"{'THRT':5}"
)

print("-" * 70)


for i in sorted(
    incidents,
    key=lambda x: (
        x["behavior"][
            "max_anomaly_score"
        ]
    ),
    reverse=True
):

    print(
        f"{i['src_ip']:16} "
        f"{i['duration_minutes']:<4} "
        f"{i['evidence_count']:<5} "
        f"{i['behavior']['max_anomaly_score']:<8.5f} "
        f"{i['threat_intel']['max_abuse_confidence_score']:<4} "
        f"{i['suricata_support']['informational']:<5} "
        f"{i['suricata_support']['suspicious']:<5} "
        f"{i['suricata_support']['threat']:<5}"
    )


print()
print("Resultado:", OUTPUT)
