#!/usr/bin/env python3
"""
Rescate de alertas que no están en el Indexer: busca cada alerta en los archivos
diarios de alertas de Wazuh (ossec-alerts-DD.json.gz). SOLO LECTURA de los archivos.

Uso: python3 escanear_alertas.py <claves.tsv> <salida.jsonl> <ossec-alerts-DD.json.gz>...
- claves.tsv: security_event_id <TAB> id de alerta (exportar_no_indexadas.sh).
- Una línea corresponde a la alerta si su campo "id" de primer nivel es exactamente ese id.
  Debe haber una sola línea distinta; si hay varias distintas, se marca "ambiguo".
- Por cada archivo calcula el sha256 del contenido descomprimido y lo compara con el .sum.
"""
import datetime
import gzip
import hashlib
import json
import os
import re
import sys

tsv, out_path, files = sys.argv[1], sys.argv[2], sys.argv[3:]
keys = {}
with open(tsv, encoding="utf-8") as f:
    for row in f:
        row = row.rstrip("\n")
        if row:
            sid, aid = row.split("\t")
            keys[aid] = {"security_event_id": int(sid), "found": []}

ALERT_ID_RE = re.compile(rb'"id"\s*:\s*"(\d{9,11}\.\d+)"')
now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
file_info = []
for path in files:
    h = hashlib.sha256()
    offset = 0
    lines = 0
    with gzip.open(path, "rb") as f:
        for raw in f:
            h.update(raw)
            lines += 1
            if any(m.decode() in keys for m in ALERT_ID_RE.findall(raw)):
                try:
                    ev = json.loads(raw.decode("utf-8", errors="ignore"))
                except json.JSONDecodeError:
                    ev = None
                aid = str(ev.get("id")) if isinstance(ev, dict) else None
                if aid in keys:                      # solo cuenta el "id" de primer nivel
                    lb = raw[:-1] if raw.endswith(b"\n") else raw
                    try:
                        text = lb.decode("utf-8")
                    except UnicodeDecodeError:
                        text = None
                    keys[aid]["found"].append({"archive_file": path, "archive_offset": offset,
                                               "archive_sha256": hashlib.sha256(lb).hexdigest(),
                                               "alert_timestamp": ev.get("timestamp"), "record_text": text})
            offset += len(raw)
    digest = h.hexdigest()
    sum_path = re.sub(r"\.gz$", "", path) + ".sum"
    sum_text = open(sum_path, encoding="utf-8", errors="replace").read() if os.path.exists(sum_path) else ""
    file_info.append({"file": path, "decompressed_bytes": offset, "lines": lines, "decompressed_sha256": digest,
                      "sum_file": sum_path if sum_text else None, "matches_sum": digest in sum_text.lower()})
    print(f"{os.path.basename(path)}: {lines} líneas, sha256 {'COINCIDE' if digest in sum_text.lower() else 'NO coincide'} con el .sum", flush=True)

counts = {}
with open(out_path, "w", encoding="utf-8", newline="\n") as out:
    for aid, k in sorted(keys.items(), key=lambda kv: kv[1]["security_event_id"]):
        distinct = {x["archive_sha256"] for x in k["found"]}
        if len(distinct) == 1 and k["found"][0]["record_text"] is not None:
            status, chosen = "ok", k["found"][0]
        elif len(distinct) > 1:
            status, chosen = "ambiguo", None
        elif k["found"]:
            status, chosen = "no_utf8", None
        else:
            status, chosen = "no_encontrado", None
        counts[status] = counts.get(status, 0) + 1
        rec = {"tipo": "alerta", "estado": status, "security_event_id": k["security_event_id"], "wazuh_alert_id": aid,
               "coincidencias": len(k["found"]), "escaneado_en": now}
        if chosen:
            rec.update({x: chosen[x] for x in ("archive_file", "archive_offset", "archive_sha256", "alert_timestamp", "record_text")})
        out.write(json.dumps(rec, ensure_ascii=False) + "\n")
    for fi in file_info:
        out.write(json.dumps({"tipo": "archivo", **fi}, ensure_ascii=False) + "\n")
print("RESULTADO ESCANEO: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
sys.exit(0 if counts.get("ok", 0) == len(keys) and all(f["matches_sum"] for f in file_info) else 2)
