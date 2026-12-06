#!/usr/bin/env python3
"""
Genera "PEGASO - Destination Discovery - v2" (para importar en n8n, SIN reemplazar el activo) a partir de la versión
publicada (n8n/workflows/publicados/pegaso-destination-discovery__Nb6crWSJnhUQQ4g8.json, a1ceddff) y las huellas que
comprueba el kit (deploy/n8n/abuseipdb-etapa1/):
  huellas_base.txt  la versión publicada hoy (el kit comprueba que producción sigue siendo esa antes de cambiar)
  huellas.txt       la v2 (el kit comprueba que lo importado/publicado es exactamente lo probado)

Cambios aprobados por Leonardo el 2026-10-16 (docs/fase5/abuseipdb-motivo-y-cupo.md):
  A7     con una confianza de abuso de AbuseIPDB menor que 25 no se crea el evento de contexto «reportes en AbuseIPDB»;
  A1-A3  la consulta pide verbose y se guarda solo un resumen: recuento por categoría y fechas con cada evento, y los 5
         últimos comentarios recortados solo en la caché de la IP.
Cambian solo:
  * Query AbuseIPDB: parámetro verbose=true (mismo endpoint, mismo cupo),
  * Classify Existing TI y Normalize AbuseIPDB Result (código de nuevo/; el de actual/ es el publicado),
  * Route TI Status: una salida más, low_reputation, sin conexión (igual que no_negative_reputation).
Todo lo demás (SQL, otros nodos HTTP, conexiones, credenciales) es idéntico. Mismo webhook POST /webhook/pegaso/discovery:
por eso el activo y la v2 nunca deben estar publicados a la vez.
Uso: python3 n8n/workflows/abuseipdb-a7/armar_workflow.py
"""
import copy
import json
import os
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True   # sin __pycache__ en el repositorio
sys.path.insert(0, HERE)
from huellas_n8n import huellas  # noqa: E402  (mismas cadenas que el SQL de los kits)

ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
BASE = os.path.join(ROOT, "n8n", "workflows", "publicados", "pegaso-destination-discovery__Nb6crWSJnhUQQ4g8.json")
KIT = os.path.join(ROOT, "deploy", "n8n", "abuseipdb-etapa1")
NS = uuid.UUID("5b0c7a51-2f3e-4d7a-9a61-6b1f0e2d8c47")
WF = "PEGASO - Destination Discovery - v2"
# Ajustes reales del workflow publicado (las exportaciones de publicados/ los guardan vacíos)
SETTINGS = {"executionOrder": "v1", "binaryMode": "separate"}
CHANGED = {"Classify Existing TI": "classify_existing_ti.js", "Normalize AbuseIPDB Result": "normalize_abuseipdb_result.js"}


def text(path):
    with open(path, encoding="utf-8") as f:
        return f.read().replace("\r\n", "\n")


base = json.loads(text(BASE))
for name, f in CHANGED.items():
    node = next(n for n in base["nodes"] if n["name"] == name)
    assert node["parameters"]["jsCode"] == text(os.path.join(HERE, "actual", f)), f"{name}: el publicado no es actual/{f}"

wf = copy.deepcopy(base)
wf["name"] = WF
wf["settings"] = SETTINGS
for n in wf["nodes"]:
    n["id"] = str(uuid.uuid5(NS, WF + "/" + n["name"]))
    if n["name"] in CHANGED:
        n["parameters"]["jsCode"] = text(os.path.join(HERE, "nuevo", CHANGED[n["name"]]))
    if n["type"] == "n8n-nodes-base.webhook":
        n["webhookId"] = str(uuid.uuid5(NS, WF + "/webhook"))
    if n["name"] == "Query AbuseIPDB":
        qp = n["parameters"]["queryParameters"]["parameters"]
        assert [x["name"] for x in qp] == ["ipAddress", "maxAgeInDays"]
        qp.append({"name": "verbose", "value": "true"})                    # A1: lista de reportes (mismo cupo)
route = next(n for n in wf["nodes"] if n["name"] == "Route TI Status")
rule = copy.deepcopy(route["parameters"]["rules"]["values"][2])          # no_negative_reputation: misma forma
rule["conditions"]["conditions"][0]["id"] = str(uuid.uuid5(NS, WF + "/low_reputation"))
rule["conditions"]["conditions"][0]["rightValue"] = rule["outputKey"] = "low_reputation"
route["parameters"]["rules"]["values"].append(rule)
wf["connections"]["Route TI Status"]["main"].append([])                   # sin conexión: no se crea evento
classify = next(n for n in wf["nodes"] if n["name"] == "Classify Existing TI")
wf["nodes"].append({
    "parameters": {"content": "## v2 (aprobado por Leonardo el 2026-10-16)\n**A7.** Con una confianza de abuso de AbuseIPDB menor que 25 "
                              "(«reportes aislados») no se crea evento de contexto: Classify Existing TI y Normalize AbuseIPDB Result "
                              "devuelven `low_reputation`, que Route TI Status deja sin conexión, igual que una puntuación 0. "
                              "La consulta se guarda en la caché igual que antes.\n\n**A1-A3.** Query AbuseIPDB pide `verbose`; "
                              "Normalize guarda solo el recuento por categoría y las fechas (con cada evento) y los 5 últimos "
                              "comentarios recortados (solo en la caché). Los comentarios son texto de terceros.\n\nMismo webhook que «PEGASO - Destination Discovery»: "
                              "nunca publicar los dos a la vez.\nDiseño: docs/fase5/abuseipdb-motivo-y-cupo.md",
                   "height": 440, "width": 460, "color": 4},
    "type": "n8n-nodes-base.stickyNote", "typeVersion": 1, "position": [classify["position"][0] - 40, classify["position"][1] - 560],
    "id": str(uuid.uuid5(NS, WF + "/Cambios v2")), "name": "Cambios v2"})

dst = os.path.join(HERE, "pegaso-destination-discovery-v2.json")
with open(dst, "w", encoding="utf-8", newline="\n") as f:
    json.dump(wf, f, ensure_ascii=False, indent=2)
    f.write("\n")
os.makedirs(KIT, exist_ok=True)
for fname, w, title in (("huellas_base.txt", base, "PEGASO - Destination Discovery publicado (a1ceddff)"), ("huellas.txt", wf, WF)):
    lines = huellas(w)
    with open(os.path.join(KIT, fname), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"# Huellas sha256 (sin \\r y sin espacios ni saltos finales) de {title}\n# nodo|clave|sha256\n" + "\n".join(lines) + "\n")
    print(f"{fname}: {len(lines)} huellas")
diff = sorted(set(huellas(wf)) ^ set(huellas(base)))
print("generado", os.path.relpath(dst, ROOT), "; diferencias con el publicado:", ", ".join(sorted({d.split('|')[0] + ':' + d.split('|')[1] for d in diff})))
