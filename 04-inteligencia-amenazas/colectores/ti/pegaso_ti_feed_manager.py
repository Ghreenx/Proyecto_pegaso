#!/usr/bin/env python3

import argparse
import csv
import io
import ipaddress
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_RECENT = "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.json"

DEFAULT_ENV = "/opt/pegaso-n8n/.env"
DEFAULT_POSTGRES_CONTAINER = "pegaso-postgres"


def load_env(path):
    values = {}
    p = Path(path)

    if not p.exists():
        return values

    for raw in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()

        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")

    return values


def utc_now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def fetch_json(url, headers=None, body=None, timeout=90):
    data = None

    if body is not None:
        data = json.dumps(body).encode("utf-8")

    req = Request(
        url,
        data=data,
        headers=headers or {},
        method="POST" if body is not None else "GET",
    )

    with urlopen(req, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def indicator_kind(value):
    value = str(value or "").strip()

    if not value:
        return None

    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass

    if "://" in value:
        return "url"

    if "." in value and " " not in value:
        return "domain"

    return None


def host_indicator_from_url(value):
    try:
        parsed = urlparse(value)
    except Exception:
        return None

    host = parsed.hostname

    if not host:
        return None

    kind = indicator_kind(host)

    if kind not in {"ip", "domain"}:
        return None

    return {
        "indicator_type": kind,
        "indicator_value": host.lower() if kind == "domain" else host,
        "port": parsed.port,
        "path": parsed.path or "/",
    }


def make_row(
    indicator_type,
    indicator_value,
    provider,
    provider_score,
    verdict,
    metadata,
    raw_response,
    queried_at,
    expires_at,
):
    return {
        "indicator_type": indicator_type,
        "indicator_value": indicator_value,
        "provider": provider,
        "provider_score": provider_score,
        "verdict": verdict,
        "metadata": metadata,
        "raw_response": raw_response,
        "queried_at": queried_at,
        "expires_at": expires_at,
    }


def normalize_threatfox(payload, now):
    data = payload.get("data") or []

    if payload.get("query_status") != "ok":
        raise RuntimeError(
            f"ThreatFox query_status={payload.get('query_status')}"
        )

    rows = []
    expires = iso(now + timedelta(hours=48))

    for item in data:
        ioc = str(item.get("ioc") or "").strip()
        ioc_type = str(item.get("ioc_type") or "").lower()

        metadata = {
            "threatfox_id": item.get("id"),
            "ioc_type": item.get("ioc_type"),
            "ioc_type_desc": item.get("ioc_type_desc"),
            "threat_type": item.get("threat_type"),
            "threat_type_desc": item.get("threat_type_desc"),
            "malware": item.get("malware"),
            "malware_printable": item.get("malware_printable"),
            "malware_alias": item.get("malware_alias"),
            "malware_malpedia": item.get("malware_malpedia"),
            "confidence_level": item.get("confidence_level"),
            "is_compromised": item.get("is_compromised"),
            "first_seen": item.get("first_seen"),
            "last_seen": item.get("last_seen"),
            "reference": item.get("reference"),
            "reporter": item.get("reporter"),
            "tags": item.get("tags") or [],
        }

        score = item.get("confidence_level")

        if ioc_type == "ip:port":
            host = ioc
            port = None

            if ioc.startswith("[") and "]:" in ioc:
                host, port_text = ioc[1:].rsplit("]:", 1)
                port = int(port_text) if port_text.isdigit() else None
            elif ":" in ioc:
                host, port_text = ioc.rsplit(":", 1)
                port = int(port_text) if port_text.isdigit() else None

            try:
                ipaddress.ip_address(host)
            except ValueError:
                continue

            ip_meta = dict(metadata)
            ip_meta["port"] = port

            rows.append(make_row(
                "ip",
                host,
                "ThreatFox",
                score,
                "listed",
                ip_meta,
                item,
                iso(now),
                expires,
            ))
            continue

        if ioc_type == "url" or "://" in ioc:
            rows.append(make_row(
                "url",
                ioc,
                "ThreatFox",
                score,
                "listed",
                metadata,
                item,
                iso(now),
                expires,
            ))

            derived = host_indicator_from_url(ioc)

            if derived:
                host_meta = dict(metadata)
                host_meta.update({
                    "derived_from": "url",
                    "source_url": ioc,
                    "port": derived.get("port"),
                    "path": derived.get("path"),
                })

                rows.append(make_row(
                    derived["indicator_type"],
                    derived["indicator_value"],
                    "ThreatFox",
                    score,
                    "listed",
                    host_meta,
                    item,
                    iso(now),
                    expires,
                ))
            continue

        kind = indicator_kind(ioc)

        if kind in {"ip", "domain"}:
            rows.append(make_row(
                kind,
                ioc.lower() if kind == "domain" else ioc,
                "ThreatFox",
                score,
                "listed",
                metadata,
                item,
                iso(now),
                expires,
            ))

    return rows


def normalize_urlhaus(payload, now):
    rows = []
    expires = iso(now + timedelta(hours=24))

    for urlhaus_id, records in payload.items():
        if not isinstance(records, list):
            continue

        for item in records:
            url = str(item.get("url") or "").strip()

            if not url:
                continue

            metadata = {
                "urlhaus_id": str(urlhaus_id),
                "url_status": item.get("url_status"),
                "dateadded": item.get("dateadded"),
                "last_online": item.get("last_online"),
                "threat": item.get("threat"),
                "tags": item.get("tags") or [],
                "urlhaus_link": item.get("urlhaus_link"),
                "reporter": item.get("reporter"),
            }

            rows.append(make_row(
                "url",
                url,
                "URLhaus",
                None,
                "listed",
                metadata,
                item,
                iso(now),
                expires,
            ))

            derived = host_indicator_from_url(url)

            if not derived:
                continue

            host_meta = dict(metadata)
            host_meta.update({
                "derived_from": "url",
                "source_url": url,
                "port": derived.get("port"),
                "path": derived.get("path"),
            })

            rows.append(make_row(
                derived["indicator_type"],
                derived["indicator_value"],
                "URLhaus",
                None,
                "listed",
                host_meta,
                item,
                iso(now),
                expires,
            ))

    return rows


def dedupe_rows(rows):
    result = {}

    for row in rows:
        key = (
            row["indicator_type"],
            row["indicator_value"],
            row["provider"],
        )

        existing = result.get(key)

        if existing is None:
            result[key] = row
            continue

        # Keep the newest row but preserve a small set of source URLs for
        # host indicators that appear in multiple URLhaus entries.
        if row["provider"] == "URLhaus":
            urls = []

            for candidate in (existing, row):
                source_url = (candidate.get("metadata") or {}).get("source_url")

                if source_url and source_url not in urls:
                    urls.append(source_url)

            merged = row
            merged["metadata"] = dict(row.get("metadata") or {})
            merged["metadata"]["sample_urls"] = urls[:5]
            result[key] = merged
        else:
            result[key] = row

    return list(result.values())


def summarize(rows):
    counts = {}

    for row in rows:
        key = (row["provider"], row["indicator_type"])
        counts[key] = counts.get(key, 0) + 1

    return counts


def write_psql(rows, container, user, database):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")

    for row in rows:
        writer.writerow([
            row["indicator_type"],
            row["indicator_value"],
            row["provider"],
            "" if row["provider_score"] is None else row["provider_score"],
            "" if row["verdict"] is None else row["verdict"],
            json.dumps(row["metadata"], ensure_ascii=False, separators=(",", ":")),
            json.dumps(row["raw_response"], ensure_ascii=False, separators=(",", ":")),
            row["queried_at"],
            row["expires_at"] or "",
        ])

    sql = """BEGIN;
CREATE TEMP TABLE pegaso_ti_stage (
    indicator_type TEXT,
    indicator_value TEXT,
    provider TEXT,
    provider_score NUMERIC,
    verdict TEXT,
    metadata JSONB,
    raw_response JSONB,
    queried_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ
);

\\copy pegaso_ti_stage (indicator_type, indicator_value, provider, provider_score, verdict, metadata, raw_response, queried_at, expires_at) FROM STDIN WITH (FORMAT csv);
"""

    sql += buf.getvalue()
    sql += """\\.

INSERT INTO threat_intelligence (
    indicator_type,
    indicator_value,
    provider,
    provider_score,
    verdict,
    metadata,
    raw_response,
    queried_at,
    expires_at,
    updated_at
)
SELECT
    indicator_type,
    indicator_value,
    provider,
    provider_score,
    NULLIF(verdict, ''),
    metadata,
    raw_response,
    queried_at,
    expires_at,
    now()
FROM pegaso_ti_stage
ON CONFLICT (indicator_type, indicator_value, provider)
DO UPDATE SET
    provider_score = EXCLUDED.provider_score,
    verdict = EXCLUDED.verdict,
    metadata = EXCLUDED.metadata,
    raw_response = EXCLUDED.raw_response,
    queried_at = EXCLUDED.queried_at,
    expires_at = EXCLUDED.expires_at,
    updated_at = now();

COMMIT;
"""

    proc = subprocess.run(
        [
            "docker", "exec", "-i", container,
            "psql",
            "-v", "ON_ERROR_STOP=1",
            "-U", user,
            "-d", database,
        ],
        input=sql,
        text=True,
        capture_output=True,
    )

    if proc.returncode != 0:
        raise RuntimeError(
            "PostgreSQL import failed:\n"
            + proc.stderr.strip()
        )

    return proc.stdout.strip()


def main():
    parser = argparse.ArgumentParser(
        description="PEGASO multi-source Threat Intelligence feed manager"
    )
    parser.add_argument("--env", default=DEFAULT_ENV)
    parser.add_argument("--days", type=int, default=1)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-threatfox", action="store_true")
    parser.add_argument("--skip-urlhaus", action="store_true")
    parser.add_argument(
        "--postgres-container",
        default=DEFAULT_POSTGRES_CONTAINER,
    )
    args = parser.parse_args()

    if args.days < 1 or args.days > 7:
        parser.error("--days debe estar entre 1 y 7")

    env = load_env(args.env)

    auth_key = (
        os.environ.get("ABUSECH_AUTH_KEY")
        or env.get("ABUSECH_AUTH_KEY")
    )

    if not auth_key:
        print(
            "ERROR: ABUSECH_AUTH_KEY no encontrada en entorno ni .env",
            file=sys.stderr,
        )
        return 2

    now = utc_now()
    rows = []

    if not args.skip_threatfox:
        print(
            f"THREATFOX fetching days={args.days}...",
            flush=True,
        )

        threatfox = fetch_json(
            THREATFOX_API,
            headers={
                "Auth-Key": auth_key,
                "Content-Type": "application/json",
                "User-Agent": "PEGASO-TI-Manager/1.0",
            },
            body={
                "query": "get_iocs",
                "days": args.days,
            },
        )

        tf_rows = normalize_threatfox(threatfox, now)
        rows.extend(tf_rows)

        print(
            f"THREATFOX normalized={len(tf_rows)}",
            flush=True,
        )

    if not args.skip_urlhaus:
        print("URLHAUS fetching recent.json...", flush=True)

        urlhaus = fetch_json(
            URLHAUS_RECENT.format(auth_key=auth_key),
            headers={
                "User-Agent": "PEGASO-TI-Manager/1.0",
            },
            timeout=180,
        )

        uh_rows = normalize_urlhaus(urlhaus, now)
        rows.extend(uh_rows)

        print(
            f"URLHAUS normalized={len(uh_rows)}",
            flush=True,
        )

    rows = dedupe_rows(rows)

    print(f"TOTAL unique_rows={len(rows)}")

    for (provider, kind), count in sorted(summarize(rows).items()):
        print(f"  {provider:10s} {kind:7s} {count}")

    sample = rows[:5]

    print("\nSAMPLE")
    for row in sample:
        print(json.dumps({
            "indicator_type": row["indicator_type"],
            "indicator_value": row["indicator_value"],
            "provider": row["provider"],
            "provider_score": row["provider_score"],
            "verdict": row["verdict"],
            "metadata": row["metadata"],
        }, ensure_ascii=False))

    if args.dry_run:
        print("\nDRY_RUN: no se modificó PostgreSQL.")
        return 0

    user = env.get("PEGASO_POSTGRES_USER") or "pegaso_app"
    database = env.get("PEGASO_POSTGRES_DB") or "pegaso"

    print("\nPOSTGRES importing...", flush=True)

    result = write_psql(
        rows,
        args.postgres_container,
        user,
        database,
    )

    if result:
        print(result)

    print(f"POSTGRES upserted={len(rows)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
