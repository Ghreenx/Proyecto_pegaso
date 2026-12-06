#!/usr/bin/env python3
"""
Rescate de los Discovery candidate antiguos: busca su registro original en
los archivos diarios de archives (.json.gz). SOLO LECTURA de los archivos.

Uso: python3 escanear_archives.py <claves.tsv> <pegaso_destination_discovery.py> <salida.jsonl> <archivo.json.gz>...

- claves.tsv (de exportar_claves.sh): security_event_id, clave Discovery
  (source_event_id), hora exacta del registro (event.time) y sesión.
- Para reconocer el registro se usa build_event() del propio script de
  Discovery instalado: la línea tiene que producir exactamente la misma
  clave, y además su "timestamp" tiene que ser idéntico a event.time.
- Por cada archivo calcula el sha256 del contenido descomprimido y lo compara
  con el .sum que Wazuh escribió al rotarlo.
- Salida: una línea JSON por candidato (estado, archivo, offset, sha256 de
  la línea, texto exacto) y una línea final por archivo.
"""
import datetime
import gzip
import hashlib
import importlib.util
import json
import os
import re
import sys
import types

fake = types.ModuleType("requests")
fake.Session = lambda: None
fake.RequestException = Exception
sys.modules["requests"] = fake

tsv, disc_path, out_path, files = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
spec = importlib.util.spec_from_file_location("disc", disc_path)
disc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(disc)

keys = {}
by_session = {}
with open(tsv, encoding="utf-8") as f:
    for row in f:
        row = row.rstrip("\n")
        if not row:
            continue
        sec_id, key, etime, session = row.split("\t")
        keys[key] = {"security_event_id": int(sec_id), "event_time": etime, "session": session, "found": []}
        by_session.setdefault(session, []).append(key)

SESSION_RE = re.compile(rb'"sessionid"\s*:\s*"?(\d+)')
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
            if b'"sessionid"' in raw:
                m = SESSION_RE.search(raw)
                if m and m.group(1).decode() in by_session:
                    try:
                        ev = json.loads(raw.decode("utf-8", errors="ignore"))
                    except json.JSONDecodeError:
                        ev = None
                    built = disc.build_event(ev) if isinstance(ev, dict) else None
                    if built and built["source_event_id"] in keys:
                        k = keys[built["source_event_id"]]
                        lb = raw[:-1] if raw.endswith(b"\n") else raw
                        try:
                            text = lb.decode("utf-8")
                        except UnicodeDecodeError:
                            text = None
                        k["found"].append({
                            "archive_file": path,
                            "archive_offset": offset,
                            "archive_sha256": hashlib.sha256(lb).hexdigest(),
                            "archive_id": ev.get("id"),
                            "archive_timestamp": ev.get("timestamp"),
                            "exact_time": ev.get("timestamp") == k["event_time"],
                            "record_text": text,
                        })
            offset += len(raw)
    digest = h.hexdigest()
    sum_path = re.sub(r"\.gz$", "", path) + ".sum"
    sum_text = open(sum_path, encoding="utf-8", errors="replace").read() if os.path.exists(sum_path) else ""
    file_info.append({
        "file": path, "decompressed_bytes": offset, "lines": lines, "decompressed_sha256": digest,
        "sum_file": sum_path if sum_text else None, "sum_text": sum_text,
        "matches_sum": digest in sum_text.lower(),
    })
    print(f"{os.path.basename(path)}: {lines} líneas, {offset / 1e9:.2f} GB descomprimidos, "
          f"sha256 {'COINCIDE' if digest in sum_text.lower() else 'NO coincide'} con el .sum", flush=True)

counts = {}
with open(out_path, "w", encoding="utf-8", newline="\n") as out:
    for key, k in sorted(keys.items(), key=lambda kv: kv[1]["security_event_id"]):
        exact = [x for x in k["found"] if x["exact_time"]]
        distinct = {x["archive_sha256"] for x in exact}
        if len(distinct) == 1 and exact[0]["record_text"] is not None:
            status, chosen = "ok", exact[0]
        elif len(distinct) > 1:
            status, chosen = "ambiguo", None
        elif exact:
            status, chosen = "no_utf8", None
        elif k["found"]:
            status, chosen = "sin_hora_exacta", None
        else:
            status, chosen = "no_encontrado", None
        counts[status] = counts.get(status, 0) + 1
        rec = {"tipo": "candidato", "estado": status, "security_event_id": k["security_event_id"],
               "source_event_id": key, "event_time": k["event_time"], "coincidencias": len(k["found"]),
               "coincidencias_hora_exacta": len(exact), "escaneado_en": now}
        if chosen:
            rec.update({x: chosen[x] for x in ("archive_file", "archive_offset", "archive_sha256",
                                                "archive_id", "archive_timestamp", "record_text")})
        else:
            rec["horas_encontradas"] = sorted({x["archive_timestamp"] for x in k["found"]})[:5]
        out.write(json.dumps(rec, ensure_ascii=False) + "\n")
    for fi in file_info:
        out.write(json.dumps({"tipo": "archivo", **fi}, ensure_ascii=False) + "\n")

print("RESULTADO ESCANEO: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
sys.exit(0 if counts.get("ok", 0) == len(keys) and all(f["matches_sum"] for f in file_info) else 2)
