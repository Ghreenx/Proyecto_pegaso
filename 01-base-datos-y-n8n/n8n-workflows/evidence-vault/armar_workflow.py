#!/usr/bin/env python3
"""
Genera pegaso-evidence-vault.json (workflow nuevo para importar en n8n) a partir de los
archivos SQL probados de esta carpeta, y imprime el sha256 normalizado de cada consulta
(sin \\r y sin espacios/saltos finales, igual que deploy/n8n/evidence-vault/nodos.sql).

Las credenciales NO van en el archivo: tras importar, en cada nodo se elige
  - Webhooks: "Header Auth" con la clave del copiador (cabecera X-PEGASO-Token).
  - Postgres: la cuenta pegaso_evidence (base pegaso).
Uso: python3 armar_workflow.py
"""
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def sql(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read().replace("\r\n", "\n").rstrip(" \n\t") + "\n"


def pg(name, node_id, query_file, replacement, pos, notes):
    p = {"operation": "executeQuery", "query": sql(query_file), "options": {}}
    if replacement:
        p["options"]["queryReplacement"] = replacement
    return {"parameters": p, "name": name, "id": node_id, "type": "n8n-nodes-base.postgres", "typeVersion": 2.7,
            "position": pos, "alwaysOutputData": False, "notesInFlow": True, "notes": notes}


def webhook(name, node_id, webhook_id, method, path, response_data, pos, notes):
    return {"parameters": {"httpMethod": method, "path": path, "authentication": "headerAuth",
                           "responseMode": "lastNode", "responseData": response_data, "options": {}},
            "name": name, "id": node_id, "webhookId": webhook_id, "type": "n8n-nodes-base.webhook", "typeVersion": 2.1,
            "position": pos, "notesInFlow": True, "notes": notes}


nodes = [
    webhook("Pending Webhook", "6f1c2a0e-1b3d-4c5e-8f70-a1b2c3d4e501", "0b7d3e52-6a41-4f2c-9d8e-5c1a2b3c4d01",
            "GET", "pegaso/evidence/pending", "allEntries", [0, 0],
            "GET ?limit=N con cabecera X-PEGASO-Token. Lo llama el copiador de Wazuh."),
    pg("Pending Originals", "6f1c2a0e-1b3d-4c5e-8f70-a1b2c3d4e502", "pendientes.sql",
       "={{ [ String($json.query?.limit ?? '200') ] }}", [260, 0],
       "Alertas vinculadas sin original (evidence_pending_v1), con espera tras fallos. Solo lectura."),
    webhook("Store Webhook", "6f1c2a0e-1b3d-4c5e-8f70-a1b2c3d4e503", "0b7d3e52-6a41-4f2c-9d8e-5c1a2b3c4d02",
            "POST", "pegaso/evidence/store", "firstEntryJson", [0, 260],
            "POST con los originales copiados del Indexer. Cabecera X-PEGASO-Token."),
    pg("Store Originals", "6f1c2a0e-1b3d-4c5e-8f70-a1b2c3d4e504", "guardar.sql",
       "={{ [ JSON.stringify($json.body ?? {}) ] }}", [260, 260],
       "Solo INSERT en evidence_original / evidence_retrieval_attempt; valida id de alerta y JSON."),
    {"parameters": {"rule": {"interval": [{"field": "minutes", "minutesInterval": 5}]}},
     "name": "Every 5 Minutes", "id": "6f1c2a0e-1b3d-4c5e-8f70-a1b2c3d4e505", "type": "n8n-nodes-base.scheduleTrigger",
     "typeVersion": 1.2, "position": [0, 520]},
    pg("Store Embedded Discovery Records", "6f1c2a0e-1b3d-4c5e-8f70-a1b2c3d4e506", "incrustados.sql", None, [260, 520],
       "Copia el registro incrustado de los Discovery TI positivos si su sha256 coincide."),
    {"parameters": {"content": "## PEGASO - Evidence Vault\nCaja fuerte de originales (paso 3 de la Fase 2b).\n"
                               "- Webhooks con Header Auth (X-PEGASO-Token).\n- Postgres con la cuenta pegaso_evidence: solo puede leer y añadir originales.\n"
                               "- SQL versionado en n8n/workflows/evidence-vault/.",
                    "height": 220, "width": 420},
     "name": "Sticky Note", "id": "6f1c2a0e-1b3d-4c5e-8f70-a1b2c3d4e507", "type": "n8n-nodes-base.stickyNote",
     "typeVersion": 1, "position": [560, 0]},
]
connections = {
    "Pending Webhook": {"main": [[{"node": "Pending Originals", "type": "main", "index": 0}]]},
    "Store Webhook": {"main": [[{"node": "Store Originals", "type": "main", "index": 0}]]},
    "Every 5 Minutes": {"main": [[{"node": "Store Embedded Discovery Records", "type": "main", "index": 0}]]},
}
wf = {"name": "PEGASO - Evidence Vault", "nodes": nodes, "connections": connections,
      "settings": {"executionOrder": "v1"}, "pinData": {}}
out = os.path.join(HERE, "pegaso-evidence-vault.json")
with open(out, "w", encoding="utf-8", newline="\n") as f:
    f.write(json.dumps(wf, ensure_ascii=False, indent=2) + "\n")
print("generado", out)
for n in nodes:
    q = n["parameters"].get("query")
    if q:
        print(f"{n['name']}|{hashlib.sha256(q.replace(chr(13) + chr(10), chr(10)).rstrip(' ' + chr(10) + chr(9)).encode()).hexdigest()}")
