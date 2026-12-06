#!/usr/bin/env python3
"""
Genera los dos workflows de la cola IA v0.5 (para importar en n8n) a partir de los archivos probados
de esta carpeta, y deploy/n8n/ia-v05/huellas.txt con el sha256 normalizado (sin \\r y sin espacios ni
saltos finales) de cada consulta, código y cuerpo, que comprueban activar_v05.sh y verificar_v05.sh.

  pegaso-encolar-ia-v0-6.json        "PEGASO - Encolar IA v0.6": cada 5 min guarda la evaluación de
                                     prioridad v1 (cuenta pegaso_priority) y encola P2+ (pegaso_app).
  pegaso-analizar-cola-ia-v0-5.json  "PEGASO - Analizar cola IA - v0.5": el analizador v0.4 publicado
                                     (publicados/pegaso-analizar-cola-ia-v0-4__wmd8EbzbPVM5sl9J.json)
                                     con las consultas, el contexto, el prompt y el validador v0.5.

Credenciales: "Postgres account" (pegaso_app, ya existe en n8n) va referenciada por su id. La del nodo
"Guardar prioridad v1" (pegaso_priority) NO va en el archivo: se elige tras importar.
Uso: python3 n8n/workflows/ia-v05/armar_workflows.py
"""
import copy
import hashlib
import json
import os
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
PG_APP = {"postgres": {"id": "Qzw5oP9xJiHgMFSQ", "name": "Postgres account"}}
NS = uuid.UUID("5b0f6a2e-2f53-4d1b-9a77-1c0e8a5f0a05")


def text(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read().replace("\r\n", "\n").rstrip(" \n\t") + "\n"


def norm_sha(s):
    return hashlib.sha256(s.replace("\r\n", "\n").rstrip(" \n\t").encode("utf-8")).hexdigest()


def nid(workflow, node):
    return str(uuid.uuid5(NS, workflow + "/" + node))


# --------------------------------------------------------------------- Encolar IA v0.6
WF_Q = "PEGASO - Encolar IA v0.6"
encolar = {
    "name": WF_Q,
    "nodes": [
        {"parameters": {"content": "## Cola IA v0.5 · 1 · Encolar por prioridad v1\n\n"
                                   "Cada 5 minutos: (1) guarda en priority_assessment la evaluación v1 de los episodios cuyo "
                                   "resultado cambió (cuenta **pegaso_priority**); (2) encola un trabajo por evaluación vigente "
                                   "P2, P3 o P4 sin disposición actividad_autorizada (cuenta pegaso_app). Un pendiente anterior "
                                   "del mismo episodio pasa a superseded (no se borra).\n\n"
                                   "La prioridad la deciden las reglas v1; la IA solo la explica. Diseño aprobado por Leonardo "
                                   "(docs/fase4/ia-diagnostico-y-diseno.md). SQL versionado en n8n/workflows/ia-v05/.",
                        "height": 260, "width": 900},
         "name": "Guía", "id": nid(WF_Q, "Guía"), "type": "n8n-nodes-base.stickyNote", "typeVersion": 1, "position": [0, 0]},
        {"parameters": {}, "name": "Prueba manual", "id": nid(WF_Q, "Prueba manual"), "type": "n8n-nodes-base.manualTrigger",
         "typeVersion": 1, "position": [0, 320], "notesInFlow": True,
         "notes": "Ejecuta lo mismo que la programación (guarda y encola de verdad)."},
        {"parameters": {"rule": {"interval": [{"field": "minutes", "minutesInterval": 5}]}},
         "name": "Programación", "id": nid(WF_Q, "Programación"), "type": "n8n-nodes-base.scheduleTrigger",
         "typeVersion": 1.2, "position": [0, 520], "notesInFlow": True, "notes": "Cada 5 minutos, solo con el workflow publicado."},
        {"parameters": {"operation": "executeQuery", "query": text("snapshot_prioridad.sql"),
                        "options": {"queryReplacement": "={{ ['n8n: " + WF_Q + "'] }}"}},
         "name": "Guardar prioridad v1", "id": nid(WF_Q, "Guardar prioridad v1"), "type": "n8n-nodes-base.postgres",
         "typeVersion": 2.7, "position": [280, 420], "notesInFlow": True,
         "notes": "Credencial de la cuenta pegaso_priority (solo lectura + INSERT en priority_assessment). "
                  "Añade fila solo si cambia la prioridad, el estado, la disposición o las reglas."},
        {"parameters": {"operation": "executeQuery", "query": text("encolar.sql"),
                        "options": {"queryReplacement": "={{ ['50'] }}"}},
         "name": "Encolar por prioridad v1", "id": nid(WF_Q, "Encolar por prioridad v1"), "type": "n8n-nodes-base.postgres",
         "typeVersion": 2.7, "position": [560, 420], "credentials": PG_APP, "notesInFlow": True,
         "notes": "Hasta 50 episodios por ejecución, primero P4. Contexto congelado: prioridad y reglas, contexto operativo "
                  "y evidencia con recuentos. Más de 16 000 caracteres: no se encola y se avisa en el resumen."},
        {"parameters": {"jsCode": text("resumen_encolado.js")},
         "name": "Resumen de cola", "id": nid(WF_Q, "Resumen de cola"), "type": "n8n-nodes-base.code",
         "typeVersion": 2, "position": [840, 420], "notesInFlow": True, "notes": "Recuento de la ejecución."},
    ],
    "connections": {
        "Prueba manual": {"main": [[{"node": "Guardar prioridad v1", "type": "main", "index": 0}]]},
        "Programación": {"main": [[{"node": "Guardar prioridad v1", "type": "main", "index": 0}]]},
        "Guardar prioridad v1": {"main": [[{"node": "Encolar por prioridad v1", "type": "main", "index": 0}]]},
        "Encolar por prioridad v1": {"main": [[{"node": "Resumen de cola", "type": "main", "index": 0}]]},
    },
    "settings": {"executionOrder": "v1"},
    "pinData": {},
}

# --------------------------------------------------------------------- Analizar cola IA v0.5
WF_A = "PEGASO - Analizar cola IA - v0.5"
V04_NAME = "pegaso-analizar-cola-ia-v0-4__wmd8EbzbPVM5sl9J.json"
v04_path = next((p for p in (os.path.join(ROOT, "n8n", "workflows", d, V04_NAME) for d in ("publicados", "inactivos"))
                 if os.path.exists(p)), None)
if v04_path is None:
    raise SystemExit("No se encontró el workflow base v0.4 (" + V04_NAME + ") en publicados/ ni inactivos/")
with open(v04_path, encoding="utf-8") as f:
    v04 = json.load(f)
assert v04["name"] == "PEGASO - Analizar cola IA - v0.4"
changes = {
    "Tomar un trabajo": ("query", "tomar_trabajo.sql",
                         "Toma el trabajo v0.5 de mayor prioridad (P4 > P3 > P2; dentro del nivel, el más antiguo) o un fallo de "
                         "infraestructura con reintento vencido. Solo si no hay ninguno running (índice singleton). Cero filas termina "
                         "la ejecución sin llamar a Ollama."),
    "Prepare AI Context": ("jsCode", "preparar_contexto.js",
                           "Carga el contexto congelado del trabajo (cola v0.5, con la prioridad v1). No vuelve a consultar ni cambia "
                           "las evidencias durante el análisis."),
    "Consultar Ollama local": ("jsonBody", "ollama_body.txt",
                               "Envía SOLO el contexto del trabajo al Ollama local. Modelo qwen3:4b-instruct, contexto 8192, máximo 1000 "
                               "tokens de salida, thinking desactivado. La IA explica la prioridad de las reglas v1; no la cambia ni actúa."),
    "Validar evaluación IA": ("jsCode", "validar.js",
                              "Rechaza respuesta incompleta, JSON incorrecto, otro episodio, citas ajenas, otra prioridad presentada como "
                              "la del episodio o reglas que no están en el contexto. NO verifica la verdad de las afirmaciones: siempre "
                              "revisión humana."),
    "Guardar evaluación": ("query", "guardar_evaluacion.sql",
                           "Guarda evaluación y validación como borrador de revisión humana. completed = terminó el proceso, no aprobación. "
                           "El token evita que otra ejecución sobrescriba este trabajo."),
    "Guardar error": ("query", "guardar_error.sql",
                      "Fallo de infraestructura (Ollama caído, timeout, conexión cortada): se reintenta en 30 min, hasta 3 intentos. "
                      "Rechazo de la validación o del contexto: no se reintenta (revisión humana)."),
}
analizar = {"name": WF_A, "nodes": [], "connections": copy.deepcopy(v04["connections"]),
            "settings": {"executionOrder": "v1"}, "pinData": {}}
seen = set()
for node in v04["nodes"]:
    n = copy.deepcopy(node)
    n["id"] = nid(WF_A, n["name"])
    if n["name"] in changes:
        key, src, notes = changes[n["name"]]
        assert key in n["parameters"], (n["name"], key)
        content = text(src)
        if key == "jsonBody":
            content = content.rstrip("\n")
        n["parameters"][key] = content
        n["notes"] = notes
        seen.add(n["name"])
    if n["name"] == "Guía":
        n["parameters"]["content"] = (
            "## Cola IA v0.5 · 2 · Analista secuencial\n\n"
            "Cada minuto intenta tomar UN trabajo v0.5 (primero P4). Si hay otro running o no hay trabajo, termina sin llamar a "
            "Ollama. Contexto → Ollama → validación → guardar evaluación o error.\n\n"
            "La prioridad la calcularon las reglas v1: la IA la explica (priority_explanation) y la validación rechaza otra "
            "prioridad o reglas inventadas. completed NO significa aprobado; siempre revisión humana. Los fallos de "
            "infraestructura se reintentan 2 veces (30 min); los rechazos no.\n\n"
            "Si n8n se interrumpe, running NO se recupera solo: revisar la ejecución antes de desbloquear.")
    analizar["nodes"].append(n)
assert seen == set(changes), set(changes) - seen

outs ={"pegaso-encolar-ia-v0-6.json": encolar, "pegaso-analizar-cola-ia-v0-5.json": analizar}
for fname, wf in outs.items():
    with open(os.path.join(HERE, fname), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(wf, ensure_ascii=False, indent=2) + "\n")
    print("generado", fname)

lines = []
for wf in (encolar, analizar):
    for n in wf["nodes"]:
        for key in ("query", "jsCode", "jsonBody"):
            if key in n["parameters"]:
                lines.append(f"{wf['name']}|{n['name']}|{key}|{norm_sha(n['parameters'][key])}")
dst = os.path.join(ROOT, "deploy", "n8n", "ia-v05", "huellas.txt")
with open(dst, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(lines) + "\n")
print("generado", dst)
print("\n".join(lines))
