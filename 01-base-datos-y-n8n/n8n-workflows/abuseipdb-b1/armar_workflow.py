#!/usr/bin/env python3
"""
Genera "PEGASO - Destination Discovery - v3" (para importar en n8n, SIN reemplazar el activo) a partir de la v2
publicada (n8n/workflows/abuseipdb-a7/pegaso-destination-discovery-v2.json; en producción coincide con sus 51 huellas,
verificado el 2026-10-17) y las huellas que comprueba el kit (deploy/n8n/abuseipdb-b1/):
  huellas_base.txt  la v2 (el kit comprueba que producción sigue siendo esa antes de cambiar)
  huellas.txt       la v3 (el kit comprueba que lo importado/publicado es exactamente lo probado)

Cambios B1 (aprobados por Leonardo; docs/fase5/abuseipdb-motivo-y-cupo.md §3.3), solo 4 nodos:
  * Check AbuseIPDB Availability: reserva (Discovery hasta 950 consultas por día de cupo; 50 para candidatos) y ritmo
    (como máximo 10 consultas cada 15 minutos), además del bloqueo compartido de siempre;
  * Defer AbuseIPDB Lookup: el motivo del aplazamiento (cupo_agotado, reserva, ritmo);
  * Store AbuseIPDB TI: los aplazados van a ti_lookup_queue (migración 016), una fila por IP y día, no a ti_lookup_attempts;
  * Normalize AbuseIPDB Result: caché según la respuesta (0 en lista blanca o CDN: 30 días; 0: 7 días; 1-24: 72 h; 25+: 24 h).
Todo lo demás (umbral 25, verbose, motivo, conexiones, credenciales) es idéntico a la v2. Mismo webhook
POST /webhook/pegaso/discovery: v2 y v3 nunca deben estar publicados a la vez.
Uso: python3 n8n/workflows/abuseipdb-b1/armar_workflow.py
"""
import copy
import json
import os
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.dont_write_bytecode = True   # sin __pycache__ en el repositorio
sys.path.insert(0, os.path.join(ROOT, "n8n", "workflows", "abuseipdb-a7"))
from huellas_n8n import escribir, huellas  # noqa: E402  (mismas cadenas que el SQL de los kits)

BASE = os.path.join(ROOT, "n8n", "workflows", "abuseipdb-a7", "pegaso-destination-discovery-v2.json")
KIT = os.path.join(ROOT, "deploy", "n8n", "abuseipdb-b1")
NS = uuid.UUID("9e3c2f70-41b8-4f1e-8d2a-6c7b5e4a3d19")
WF = "PEGASO - Destination Discovery - v3"
CHANGED = {   # nodo -> (clave, archivo)
    "Check AbuseIPDB Availability": ("query", "check_abuseipdb_availability.sql"),
    "Defer AbuseIPDB Lookup": ("jsCode", "defer_abuseipdb_lookup.js"),
    "Store AbuseIPDB TI": ("query", "store_abuseipdb_ti.sql"),
    "Normalize AbuseIPDB Result": ("jsCode", "normalize_abuseipdb_result.js"),
}


def text(path):
    with open(path, encoding="utf-8") as f:
        return f.read().replace("\r\n", "\n")


base = json.loads(text(BASE))
assert base["name"] == "PEGASO - Destination Discovery - v2"
for name, (key, f) in CHANGED.items():
    node = next(n for n in base["nodes"] if n["name"] == name)
    assert node["parameters"][key] == text(os.path.join(HERE, "actual", f)), f"{name}: la v2 no es actual/{f}"

wf = copy.deepcopy(base)
wf["name"] = WF
for n in wf["nodes"]:
    n["id"] = str(uuid.uuid5(NS, WF + "/" + n["name"]))
    if n["name"] in CHANGED:
        key, f = CHANGED[n["name"]]
        n["parameters"][key] = text(os.path.join(HERE, "nuevo", f))
    if n["type"] == "n8n-nodes-base.webhook":
        n["webhookId"] = str(uuid.uuid5(NS, WF + "/webhook"))
check = next(n for n in wf["nodes"] if n["name"] == "Check AbuseIPDB Availability")
wf["nodes"].append({
    "parameters": {"content": "## v3 (B1, aprobado por Leonardo)\n**Reserva y ritmo** (Check AbuseIPDB Availability): Discovery usa "
                              "como máximo 950 consultas por día de cupo (las otras 50 quedan para candidatos) y 10 cada 15 minutos.\n\n"
                              "**Una fila por IP y día** (Store AbuseIPDB TI): los aplazamientos van a `ti_lookup_queue` (016) con "
                              "su motivo (cupo_agotado, reserva, ritmo), no a `ti_lookup_attempts`.\n\n**Caché según la respuesta** "
                              "(Normalize): 0 en lista blanca o CDN, 30 días; 0, 7 días; 1-24, 72 h; 25 o más, 24 h.\n\n"
                              "Mismo webhook que la v2: nunca publicar las dos a la vez.\nDiseño: docs/fase5/abuseipdb-motivo-y-cupo.md",
                   "height": 420, "width": 460, "color": 5},
    "type": "n8n-nodes-base.stickyNote", "typeVersion": 1, "position": [check["position"][0] - 40, check["position"][1] + 220],
    "id": str(uuid.uuid5(NS, WF + "/Cambios v3")), "name": "Cambios v3"})

dst = os.path.join(HERE, "pegaso-destination-discovery-v3.json")
with open(dst, "w", encoding="utf-8", newline="\n") as f:
    json.dump(wf, f, ensure_ascii=False, indent=2)
    f.write("\n")
os.makedirs(KIT, exist_ok=True)
print("huellas_base.txt:", escribir(os.path.join(KIT, "huellas_base.txt"), base, "PEGASO - Destination Discovery - v2 (publicada)"), "huellas")
print("huellas.txt:", escribir(os.path.join(KIT, "huellas.txt"), wf, WF), "huellas")
diff = sorted(set(huellas(wf)) ^ set(huellas(base)))
print("generado", os.path.relpath(dst, ROOT), "; diferencias con la v2:", ", ".join(sorted({d.split('|')[0] + ':' + d.split('|')[1] for d in diff})))
