#!/usr/bin/env python3
"""
Prueba con datos reales, SOLO LECTURA, en el servidor Wazuh.

Uso:  python3 probar_en_wazuh.py <discovery_actual.py> <discovery_nuevo.py> [MB] [archivo]

- Lee los últimos MB (por defecto 50) de /var/ossec/logs/archives/archives.json.
- No envía nada (requests se sustituye) y no abre la base de estado del script.
- Para cada registro: build_event() actual y nuevo deben dar lo mismo.
- Para cada elegible: la referencia nueva (archive_reference) debe apuntar a la
  línea exacta (se vuelve a leer en su offset), su sha256 debe coincidir y el texto
  enviado debe ser idéntico a la línea.
- Muestra tamaños, para estimar cuánto crece cada envío a n8n.
"""
import hashlib
import importlib.util
import json
import os
import sys
import types

fake = types.ModuleType("requests")
fake.Session = lambda: None
fake.RequestException = Exception
sys.modules["requests"] = fake


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


old = load(sys.argv[1], "disc_actual")
new = load(sys.argv[2], "disc_nuevo")
mb = int(sys.argv[3]) if len(sys.argv) > 3 else 50
path = sys.argv[4] if len(sys.argv) > 4 else new.ARCHIVES  # 4.º argumento: solo para probar fuera de Wazuh

size = os.path.getsize(path)
start = max(0, size - mb * 1024 * 1024)
stats = dict(lines=0, invalid_json=0, eligible=0, build_diff=0, no_id=0, ref_bad=0,
             sha_bad=0, text_none=0, text_bad=0)
rec_sizes = []
added = []
sample = None

with open(path, "rb") as f, open(path, "rb") as g:
    f.seek(start)
    if start:
        f.readline()  # primera línea parcial
    while True:
        pos = f.tell()
        if pos >= size:
            break
        raw = f.readline()
        if not raw or not raw.endswith(b"\n"):
            break
        stats["lines"] += 1
        try:
            ev = json.loads(raw.decode("utf-8", errors="ignore"))
        except json.JSONDecodeError:
            stats["invalid_json"] += 1
            continue
        a = old.build_event(ev)
        b = new.build_event(ev)
        if a != b:
            stats["build_diff"] += 1
        if not b:
            continue
        stats["eligible"] += 1
        ref = new.archive_reference(ev, raw, pos)
        if ref["archive_id"] is None:
            stats["no_id"] += 1
        g.seek(ref["archive_offset"])
        again = g.readline()
        if again != raw or ref["archive_id"] != ev.get("id") or ref["archive_timestamp"] != ev.get("timestamp"):
            stats["ref_bad"] += 1
        if hashlib.sha256(again[:-1]).hexdigest() != ref["archive_sha256"]:
            stats["sha_bad"] += 1
        if ref["archive_record"] is None:
            stats["text_none"] += 1
        elif (ref["archive_record"].encode("utf-8") != raw[:-1]
              or json.loads(ref["archive_record"]) != ev):
            stats["text_bad"] += 1
        else:
            rec_sizes.append(len(raw) - 1)
        before = len(json.dumps(b, ensure_ascii=False).encode("utf-8"))
        after = len(json.dumps({**b, **ref}, ensure_ascii=False).encode("utf-8"))
        added.append(after - before)
        if sample is None:
            sample = {k: ref[k] for k in ("archive_id", "archive_timestamp", "archive_offset", "archive_sha256")}

print(f"archivo: {path} ({size / 1048576:.0f} MB); leídos los últimos {mb} MB desde el byte {start}")
for k, v in stats.items():
    print(f"  {k}: {v}")
if added:
    rec_sizes.sort()
    added.sort()
    print(f"  tamaño del registro original: mediana {rec_sizes[len(rec_sizes) // 2] if rec_sizes else 0} B, "
          f"máximo {rec_sizes[-1] if rec_sizes else 0} B")
    print(f"  bytes añadidos por envío a n8n: mediana {added[len(added) // 2]} B, máximo {added[-1]} B")
    print(f"  ejemplo de referencia: {json.dumps(sample)}")

problems = []
if stats["eligible"] == 0:
    problems.append("no hay registros elegibles en el tramo leído (aumentar MB)")
for k in ("build_diff", "ref_bad", "sha_bad", "text_bad"):
    if stats[k]:
        problems.append(f"{k}={stats[k]}")
if stats["no_id"]:
    print(f"AVISO: {stats['no_id']} registros elegibles sin campo 'id' (se envían igual, con archive_id null)")
if stats["text_none"]:
    print(f"AVISO: {stats['text_none']} registros no UTF-8 (se envía la referencia pero no el texto)")
print("RESULTADO DATOS REALES: " + ("OK" if not problems else "FALLO " + ", ".join(problems)))
sys.exit(1 if problems else 0)
