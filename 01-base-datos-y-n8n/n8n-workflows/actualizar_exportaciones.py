#!/usr/bin/env python3
"""
Actualiza las exportaciones de solo lectura de los workflows PEGASO (publicados/, inactivos/ y el manifiesto)
a partir de la salida de la consulta de exportación (workflows_export.jsonl de deploy/auditoria/utm/auditoria_utm_n8n.sh,
la misma consulta del 2026-10-15).

  * Activos: versión publicada (activeVersionId) en publicados/<nombre>__<id>.json.
  * Inactivos o archivados: versión del editor en inactivos/<nombre>__<id>.json.
  * Un workflow que cambia de estado se mueve de carpeta (se borra la copia vieja; queda en el historial de Git).
Formato idéntico al de las exportaciones anteriores: {name, nodes, connections, settings: {}, pinData: {}}, sangría 2.
Uso: python3 n8n/workflows/actualizar_exportaciones.py <workflows_export.jsonl> <captura UTC, p. ej. 2026-10-16T05:56Z>
"""
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MANIFEST = os.path.join(HERE, "manifest-2026-10-15.json")


def records(text):
    """Valores JSON seguidos (psql puede partir un registro en varias líneas)."""
    dec, i, out = json.JSONDecoder(), 0, []
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return out
        obj, i = dec.raw_decode(text, i)
        out.append(obj)


def slug(name):
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", name.lower())).strip("-")


def main(src, captured_at):
    recs = records(open(src, encoding="utf-8").read())
    published_rows = next((r["rows"] or [] for r in recs if r.get("q") == "published_version"), [])
    pub_at = {r["workflowId"]: r for r in published_rows}
    wfs = [r for r in recs if "id" in r]
    manifest = []
    keep = set()
    for w in wfs:
        active = bool(w["active"]) and w.get("published") is not None
        version = w["published"] if active else w["editor"]
        folder = "publicados" if active else "inactivos"
        rel = f"n8n/workflows/{folder}/{slug(w['name'])}__{w['id']}.json"
        data = (json.dumps({"name": w["name"], "nodes": version["nodes"], "connections": version["connections"],
                            "settings": {}, "pinData": {}}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        with open(os.path.join(ROOT, rel), "wb") as f:
            f.write(data)
        keep.add(os.path.normcase(os.path.join(ROOT, rel)))
        row = pub_at.get(w["id"]) or {}
        manifest.append({
            "id": w["id"], "name": w["name"], "active": bool(w["active"]), "archived": bool(w["isArchived"]),
            "exported_version": "published" if active else "editor",
            "versionId_editor": w["versionId"], "activeVersionId": w["activeVersionId"],
            "published_version_created_at": w["published"]["createdAt"] if active else None,
            "published_at": row.get("updatedAt") if active else None,
            "updated_at": w["updatedAt"], "node_count": len(version["nodes"]), "file": rel,
            "sha256": hashlib.sha256(data).hexdigest(),
        })
    removed = []
    for folder in ("publicados", "inactivos"):
        for name in os.listdir(os.path.join(HERE, folder)):
            p = os.path.join(HERE, folder, name)
            if name.endswith(".json") and os.path.normcase(p) not in keep:
                os.remove(p)
                removed.append(f"n8n/workflows/{folder}/{name}")
    old = json.load(open(MANIFEST, encoding="utf-8"))
    new = {"captured_at": captured_at, "source": old["source"],
           "note": "Activos: versión publicada (activeVersionId). Inactivos: versión del editor. "
                   "Captura tras activar la cola IA v0.5 (Fase 4): publicados \"PEGASO - Encolar IA v0.6\" y "
                   "\"PEGASO - Analizar cola IA - v0.5\"; despublicados (no borrados) \"PEGASO - Analizar cola IA - v0.4\" y "
                   "\"PEGASO - Encolar episodios ampliados - v0.5\".",
           "workflows": sorted(manifest, key=lambda m: (m["name"], m["id"]))}
    with open(MANIFEST, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(new, ensure_ascii=False, indent=2) + "\n")
    for m in new["workflows"]:
        print(f"{'publicado' if m['active'] else 'inactivo '} {m['id']} {m['name']} ({m['node_count']} nodos) -> {m['file']}")
    for r in removed:
        print("movido/eliminado:", r)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
