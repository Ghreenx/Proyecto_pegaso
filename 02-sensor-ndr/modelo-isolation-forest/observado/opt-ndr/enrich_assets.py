import json

INPUT = "/opt/ndr/correlated_evidence.jsonl"
ASSETS = "/opt/ndr/assets.json"
OUTPUT = "/opt/ndr/correlated_enriched.jsonl"


with open(ASSETS) as f:
    assets = json.load(f)


total = 0
known = 0
unknown = 0


with open(INPUT) as src, open(OUTPUT, "w") as dst:

    for line in src:

        try:
            evidence = json.loads(line)
        except json.JSONDecodeError:
            continue

        ip = evidence.get("src_ip")

        asset = assets.get(ip)

        if asset:
            known += 1

            evidence["asset_context"] = {
                "known_asset": True,
                "site": asset.get("site"),
                "asset_type": asset.get("asset_type"),
                "technology": asset.get("technology"),
                "hosts_virtual_machines":
                    asset.get("hosts_virtual_machines"),
                "criticality": asset.get("criticality"),
                "notes": asset.get("notes")
            }

        else:
            unknown += 1

            evidence["asset_context"] = {
                "known_asset": False,
                "site": evidence.get("site"),
                "asset_type": "unknown",
                "technology": None,
                "hosts_virtual_machines": None,
                "criticality": None,
                "notes": None
            }

        dst.write(
            json.dumps(
                evidence,
                separators=(",", ":")
            ) + "\n"
        )

        total += 1


print()
print("ENRIQUECIMIENTO DE ACTIVOS")
print("==========================")
print(f"Evidencias procesadas : {total}")
print(f"Activos conocidos     : {known}")
print(f"Activos no inventariados: {unknown}")
print(f"Resultado             : {OUTPUT}")
