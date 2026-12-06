"""Huellas sha256 de un workflow de n8n (las mismas cadenas que calcula el SQL de los kits verificar_discovery_v*.sh en la
base de n8n): tipo y versión de cada nodo, consultas, código, cuerpos, modo, parámetros HTTP, webhook, condiciones de los IF,
reglas de los Switch y conexiones. Las notas (sticky notes) no cuentan."""
import hashlib


def sha(s):
    return hashlib.sha256(s.replace("\r\n", "\n").rstrip(" \n\t").encode("utf-8")).hexdigest()


def huellas(wf):
    """nodo|clave|sha256, en el orden de los nombres de nodo (bytes UTF-8)."""
    out = []
    for n in sorted(wf["nodes"], key=lambda n: n["name"].encode("utf-8")):
        if n["type"] == "n8n-nodes-base.stickyNote":
            continue
        p, name = n["parameters"], n["name"]
        out.append((name, "tipo", f"{n['type']}@{n['typeVersion']}|{n.get('onError', '-')}"))
        for key in ("query", "jsCode", "jsonBody", "mode"):
            if p.get(key) is not None:
                out.append((name, key, p[key]))
        if n["type"] == "n8n-nodes-base.httpRequest":
            pairs = lambda k: ";".join(f"{x['name']}={x['value']}" for x in p.get(k, {}).get("parameters", []))
            out.append((name, "http", f"{p.get('method', '-')}|{p.get('url', '-')}|{pairs('queryParameters')}|{pairs('headerParameters')}"))
        if n["type"] == "n8n-nodes-base.webhook":
            out.append((name, "webhook", f"{p.get('httpMethod', '-')}|{p.get('path', '-')}"))
        if n["type"] == "n8n-nodes-base.if":
            out.append((name, "condiciones", ",".join(f"{c['leftValue']}|{c['operator']['operation']}|{c['rightValue']}"
                                                      for c in p["conditions"]["conditions"])))
        if n["type"] == "n8n-nodes-base.switch":
            out.append((name, "reglas", ",".join(f"{v['outputKey']}|{c['leftValue']}|{c['operator']['operation']}|{c['rightValue']}"
                                                 for v in p["rules"]["values"] for c in v["conditions"]["conditions"])))
    edges = sorted((src.encode("utf-8"), i, t["node"].encode("utf-8"), t["index"])
                   for src, v in wf["connections"].items() for i, outs in enumerate(v.get("main", [])) for t in outs)
    out.append(("(workflow)", "conexiones", "\n".join(f"{a.decode()}|{i}|{b.decode()}|{j}" for a, i, b, j in edges)))
    return [f"{n}|{k}|{sha(v)}" for n, k, v in out]


def escribir(path, wf, titulo):
    lines = huellas(wf)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"# Huellas sha256 (sin \\r y sin espacios ni saltos finales) de {titulo}\n# nodo|clave|sha256\n" + "\n".join(lines) + "\n")
    return len(lines)
