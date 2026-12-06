import json

INPUT = "/opt/ndr/correlated_enriched.jsonl"
OUTPUT = "/opt/ndr/semantic_evidence.jsonl"


def classify_suricata(e):
    signature = str(e.get("signature") or "").lower()
    category = str(e.get("category") or "").lower()

    # --------------------------------------------------------
    # EVIDENCIA INFORMATIVA
    # --------------------------------------------------------

    informational_signatures = [
        "et info",
        "suricata stream packet with invalid ack",
        "suricata stream shutdown rst invalid ack",
    ]

    informational_categories = [
        "misc activity",
        "generic protocol command decode",
        "not suspicious traffic",
    ]

    if any(x in signature for x in informational_signatures):
        return "informational"

    if any(x in category for x in informational_categories):
        return "informational"


    # --------------------------------------------------------
    # EVIDENCIA FUERTE DE AMENAZA
    # --------------------------------------------------------

    threat_terms = [
        "malware",
        "trojan",
        "command and control",
        "command-and-control",
        "c2",
        "exploit",
        "ransomware",
        "phishing",
        "credential",
        "botnet",
        "backdoor",
        "shellcode",
    ]

    text = f"{signature} {category}"

    if any(x in text for x in threat_terms):
        return "threat"


    # --------------------------------------------------------
    # RESTO
    # --------------------------------------------------------
    #
    # No afirmamos que sea amenaza.
    # Queda como evidencia que merece revisión.
    # --------------------------------------------------------

    return "suspicious"


total = 0

with open(INPUT) as src, open(OUTPUT, "w") as dst:

    for line in src:

        try:
            evidence = json.loads(line)
        except json.JSONDecodeError:
            continue

        semantic = {
            "informational": [],
            "suspicious": [],
            "threat": []
        }

        for item in evidence.get(
            "suricata_source_unique", []
        ):

            strength = classify_suricata(item)

            enriched = dict(item)
            enriched["evidence_strength"] = strength

            semantic[strength].append(enriched)

        evidence["semantic_support"] = {

            "suricata": {
                "informational_count":
                    len(semantic["informational"]),

                "suspicious_count":
                    len(semantic["suspicious"]),

                "threat_count":
                    len(semantic["threat"]),

                "informational":
                    semantic["informational"],

                "suspicious":
                    semantic["suspicious"],

                "threat":
                    semantic["threat"]
            }
        }

        dst.write(
            json.dumps(
                evidence,
                separators=(",", ":")
            ) + "\n"
        )

        total += 1


print()
print("CLASIFICACION SEMANTICA")
print("=======================")
print(f"Evidencias procesadas : {total}")
print(f"Resultado             : {OUTPUT}")
print()


with open(OUTPUT) as f:

    rows = []

    for line in f:

        try:
            e = json.loads(line)
        except:
            continue

        s = e["semantic_support"]["suricata"]

        rows.append({
            "ip": e.get("src_ip"),
            "window": e.get("window_start"),
            "score": e.get("anomaly_score", 0),
            "info": s["informational_count"],
            "susp": s["suspicious_count"],
            "threat": s["threat_count"],
        })


rows.sort(
    key=lambda x: x["score"],
    reverse=True
)


print(
    f"{'IP':16} "
    f"{'ANOM':8} "
    f"{'INFO':6} "
    f"{'SUSP':6} "
    f"{'THREAT':7} "
    f"VENTANA"
)

print("-" * 80)


for r in rows:

    print(
        f"{r['ip']:16} "
        f"{r['score']:<8.5f} "
        f"{r['info']:<6} "
        f"{r['susp']:<6} "
        f"{r['threat']:<7} "
        f"{r['window']}"
    )
