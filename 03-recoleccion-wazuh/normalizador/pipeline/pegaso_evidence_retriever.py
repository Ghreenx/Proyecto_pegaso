#!/usr/bin/env python3
"""
PEGASO - copiador de originales a la caja fuerte (paso 3 de la Fase 2b).

Corre en el servidor Wazuh (el Indexer solo escucha en 127.0.0.1) cada 5 minutos:
  1. Pide a n8n los pendientes: GET <N8N>/pending?limit=N (cabecera X-PEGASO-Token).
  2. Para cada alerta busca su "id" en el Indexer (primero en el índice diario que
     indica el id, después en wazuh-alerts-*). Solo sigue si hay EXACTAMENTE 1 documento.
  3. Descarga /<índice>/_source/<_id>: el texto tal como lo guarda el Indexer.
  4. Envía los originales y los fallos propios de cada evento (no encontrado, ambiguo,
     id distinto) a n8n: POST <N8N>/store. n8n los inserta con la cuenta pegaso_evidence.

Si falla la infraestructura (Indexer o n8n caídos, clave incorrecta), la ronda se
detiene SIN registrar fallos por evento, para no penalizar eventos que sí existen.

Configuración: /etc/pegaso/evidence.env (root, 600; fuera de Git):
  PEGASO_INDEXER_URL       (https://127.0.0.1:9200)
  PEGASO_INDEXER_USER / PEGASO_INDEXER_PASSWORD   usuario de solo lectura de wazuh-alerts-*
  PEGASO_N8N_URL           (http://N8N-DB:5678/webhook/pegaso/evidence)
  PEGASO_EVIDENCE_TOKEN    clave de la cabecera X-PEGASO-Token
  PEGASO_BATCH             (500)
Uso: pegaso_evidence_retriever.py [--dry-run] [--limit N] [--env ARCHIVO]
"""
import argparse
import datetime
import json
import os
import sys

import requests

RETRIEVER = "pegaso_evidence_retriever@wazuh"
TIMEOUT = 15
STORE_CHUNK = 100


class InfraError(Exception):
    """Fallo de infraestructura: se detiene la ronda sin registrar nada por evento."""


def load_env(path):
    cfg = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip().strip('"').strip("'")
    for k in list(cfg) + [k for k in os.environ if k.startswith("PEGASO_")]:
        if k in os.environ:
            cfg[k] = os.environ[k]
    return cfg


class Indexer:
    def __init__(self, url, user, password):
        self.url = url.rstrip("/")
        self.s = requests.Session()
        self.s.auth = (user, password)
        self.s.verify = False  # 127.0.0.1 con certificado propio del Indexer: el tráfico no sale del servidor
        self.s.headers["Content-Type"] = "application/json"

    def _req(self, method, path, **kw):
        try:
            r = self.s.request(method, f"{self.url}/{path}", timeout=TIMEOUT, **kw)
        except requests.RequestException as exc:
            raise InfraError(f"Indexer no responde: {exc}") from exc
        if r.status_code in (401, 403):
            raise InfraError(f"Indexer rechaza las credenciales (HTTP {r.status_code})")
        if r.status_code >= 500:
            raise InfraError(f"Indexer HTTP {r.status_code}: {r.text[:200]}")
        return r

    def find(self, index, alert_id):
        body = json.dumps({"query": {"term": {"id": alert_id}}, "size": 2, "_source": False})
        r = self._req("POST", f"{index}/_search?ignore_unavailable=true&allow_no_indices=true", data=body)
        if r.status_code != 200:
            raise InfraError(f"búsqueda en {index}: HTTP {r.status_code}: {r.text[:200]}")
        return [(h["_index"], h["_id"]) for h in r.json().get("hits", {}).get("hits", [])]

    def source(self, index, doc_id):
        r = self._req("GET", f"{index}/_source/{requests.utils.quote(doc_id, safe='')}")
        if r.status_code != 200:
            return None, f"HTTP {r.status_code} al descargar el documento"
        return r.content, None


class N8n:
    def __init__(self, url, token):
        self.url = url.rstrip("/")
        self.s = requests.Session()
        self.s.headers["X-PEGASO-Token"] = token

    def pending(self, limit):
        try:
            r = self.s.get(f"{self.url}/pending", params={"limit": str(limit)}, timeout=60)
        except requests.RequestException as exc:
            raise InfraError(f"n8n no responde: {exc}") from exc
        if r.status_code != 200:
            raise InfraError(f"n8n pending HTTP {r.status_code}: {r.text[:200]}")
        try:
            data = r.json()
        except ValueError:
            data = []
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            data = []
        return [x for x in data if isinstance(x, dict) and x.get("security_event_id") and x.get("wazuh_alert_id")]

    def store(self, items):
        try:
            r = self.s.post(f"{self.url}/store", json={"retriever": RETRIEVER, "items": items}, timeout=120)
        except requests.RequestException as exc:
            raise InfraError(f"n8n no responde al guardar: {exc}") from exc
        if r.status_code != 200:
            raise InfraError(f"n8n store HTTP {r.status_code}: {r.text[:200]}")
        try:
            res = r.json()
        except ValueError:
            res = {}
        return res[0] if isinstance(res, list) and res else res


def retrieve_one(ix, item):
    sid = int(item["security_event_id"])
    alert_id = str(item["wazuh_alert_id"])
    hint = item.get("wazuh_index_hint")
    searched = []
    hits = []
    if hint:
        searched.append(hint)
        hits = ix.find(hint, alert_id)
    if not hits:
        searched.append("wazuh-alerts-*")
        hits = ix.find("wazuh-alerts-*", alert_id)
    if not hits:
        return {"security_event_id": sid, "status": "not_found", "detail": {"alert_id": alert_id, "searched": searched}}
    if len(hits) > 1:
        return {"security_event_id": sid, "status": "ambiguous",
                "detail": {"alert_id": alert_id, "hits": [f"{i}/_doc/{d}" for i, d in hits]}}
    index, doc_id = hits[0]
    raw, err = ix.source(index, doc_id)
    if err:
        return {"security_event_id": sid, "status": "error", "detail": {"alert_id": alert_id, "motivo": err}}
    try:
        text = raw.decode("utf-8")
        doc = json.loads(text)
    except (UnicodeDecodeError, ValueError):
        return {"security_event_id": sid, "status": "error",
                "detail": {"alert_id": alert_id, "motivo": "el documento no es JSON UTF-8 válido"}}
    if not isinstance(doc, dict) or str(doc.get("id")) != alert_id:
        return {"security_event_id": sid, "status": "error",
                "detail": {"alert_id": alert_id, "motivo": "el campo id del documento no coincide", "location": f"{index}/_doc/{doc_id}"}}
    return {"security_event_id": sid, "status": "ok", "origin_ref": alert_id,
            "source_location": f"{index}/_doc/{doc_id}", "document_text": text,
            "retrieved_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="copia del Indexer pero no envía nada a n8n")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--env", default="/etc/pegaso/evidence.env")
    a = ap.parse_args(argv)
    cfg = load_env(a.env)
    for k in ("PEGASO_INDEXER_USER", "PEGASO_INDEXER_PASSWORD", "PEGASO_EVIDENCE_TOKEN"):
        if not cfg.get(k):
            print(f"CONFIG_ERROR falta {k} en {a.env}")
            return 2
    try:
        requests.packages.urllib3.disable_warnings()
    except Exception:
        pass
    ix = Indexer(cfg.get("PEGASO_INDEXER_URL", "https://127.0.0.1:9200"), cfg["PEGASO_INDEXER_USER"], cfg["PEGASO_INDEXER_PASSWORD"])
    n8n = N8n(cfg.get("PEGASO_N8N_URL", "http://N8N-DB:5678/webhook/pegaso/evidence"), cfg["PEGASO_EVIDENCE_TOKEN"])
    limit = a.limit or int(cfg.get("PEGASO_BATCH", "500"))
    counts = {"pending": 0, "ok": 0, "not_found": 0, "ambiguous": 0, "error": 0, "accepted": 0, "stored": 0, "failures_logged": 0}
    try:
        pending = n8n.pending(limit)
        counts["pending"] = len(pending)
        results = []
        for item in pending:
            res = retrieve_one(ix, item)
            counts[res["status"]] += 1
            if res["status"] != "ok":
                print(f"{res['status'].upper()} event={res['security_event_id']} {json.dumps(res.get('detail', {}), ensure_ascii=False)}")
            results.append(res)
        if a.dry_run:
            sizes = sorted(len(r["document_text"].encode()) for r in results if r["status"] == "ok")
            if sizes:
                print(f"DRY_RUN tamaño de los originales: mediana {sizes[len(sizes) // 2]} B, máximo {sizes[-1]} B")
        else:
            for i in range(0, len(results), STORE_CHUNK):
                res = n8n.store(results[i:i + STORE_CHUNK]) or {}
                for k in ("accepted", "stored", "failures_logged"):
                    counts[k] += int(res.get(k) or 0)
    except InfraError as exc:
        print(f"INFRA_ERROR {exc}")
        print("STATS " + " ".join(f"{k}={v}" for k, v in counts.items()) + (" dry_run=1" if a.dry_run else ""))
        return 1
    print("STATS " + " ".join(f"{k}={v}" for k, v in counts.items()) + (" dry_run=1" if a.dry_run else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
