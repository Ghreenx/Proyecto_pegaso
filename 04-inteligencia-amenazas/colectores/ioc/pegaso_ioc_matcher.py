#!/usr/bin/env python3

import argparse
import hashlib
import ipaddress
import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_INPUT = "/var/ossec/logs/archives/archives.json"
DEFAULT_CACHE = "/var/lib/pegaso/ti_cache.json"
DEFAULT_OUTPUT = "/var/lib/pegaso/evidence_ioc.jsonl"
DEFAULT_STATE_DB = "/var/lib/pegaso/ioc_matcher.db"

PROTO_NUMBERS = {
    "1": "icmp",
    "6": "tcp",
    "17": "udp",
    "58": "icmpv6",
}


def parse_iso(value):
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def is_public_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return (
        not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def source_site(data):
    devname = str(data.get("devname") or "")
    if devname == "FortiGate-40F":
        return "p5"
    if devname == "ROYAL_CENTER":
        return "p14"
    return None


def normalize_transport(proto):
    if proto is None:
        return None
    value = str(proto).lower()
    return PROTO_NUMBERS.get(value, value)


def open_state_db(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute("""
        CREATE TABLE IF NOT EXISTS file_state (
            path TEXT PRIMARY KEY,
            inode INTEGER,
            offset INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.commit()
    return db


def get_state(db, path):
    row = db.execute(
        "SELECT inode, offset FROM file_state WHERE path = ?",
        (path,),
    ).fetchone()
    return row if row else (None, None)


def save_state(db, path, inode, offset, commit=True):
    db.execute("""
        INSERT INTO file_state(path, inode, offset, updated_at)
        VALUES (?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(path) DO UPDATE SET
            inode = excluded.inode,
            offset = excluded.offset,
            updated_at = CURRENT_TIMESTAMP
    """, (path, inode, offset))

    if commit:
        db.commit()


def load_cache(path):
    with open(path, "r", encoding="utf-8") as f:
        payload = json.load(f)

    indicators = payload.get("indicators")
    if not isinstance(indicators, list):
        raise ValueError("ti_cache.json debe contener un arreglo 'indicators'")

    now = datetime.now(timezone.utc)
    index = {}

    for item in indicators:
        if not isinstance(item, dict):
            continue
        if str(item.get("indicator_type") or "").lower() != "ip":
            continue

        value = str(item.get("indicator_value") or "").strip()
        if not is_public_ip(value):
            continue

        expires_at = parse_iso(item.get("expires_at"))
        if expires_at is not None and expires_at <= now:
            continue

        record = {
            "provider": item.get("provider"),
            "provider_score": item.get("provider_score"),
            "verdict": item.get("verdict"),
            "queried_at": item.get("queried_at"),
            "expires_at": item.get("expires_at"),
            "metadata": item.get("metadata") or {},
        }
        index.setdefault(value, []).append(record)

    return index


def is_fortigate_forward_traffic(raw):
    data = raw.get("data") or {}
    return (
        data.get("type") == "traffic"
        and data.get("subtype") == "forward"
        and bool(data.get("dstip"))
    )


def make_evidence_id(raw, data, matches):
    source_event_id = str(raw.get("id") or "")
    seed = "|".join([
        source_event_id,
        str(data.get("srcip") or ""),
        str(data.get("srcport") or ""),
        str(data.get("dstip") or ""),
        str(data.get("dstport") or ""),
        str(data.get("proto") or ""),
        ",".join(sorted(str(m.get("provider") or "") for m in matches)),
    ])
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
    return f"ioc-{digest}"


def build_evidence(raw, matches):
    data = raw.get("data") or {}
    return {
        "evidence_id": make_evidence_id(raw, data, matches),
        "evidence_type": "threat_intelligence_match",
        "source_module": "pegaso_ioc_matcher",
        "site": source_site(data),
        "event_time": raw.get("timestamp"),
        "source_event_id": raw.get("id"),
        "src_ip": data.get("srcip"),
        "src_port": as_int(data.get("srcport")),
        "dst_ip": data.get("dstip"),
        "dst_port": as_int(data.get("dstport")),
        "transport": normalize_transport(data.get("proto")),
        "application": data.get("app") or data.get("service"),
        "firewall_action": data.get("action"),
        "indicator_type": "ip",
        "indicator_value": data.get("dstip"),
        "ti_match": True,
        "matches": matches,
        "source_context": {
            "vendor": "Fortinet",
            "product": "FortiGate",
            "device": data.get("devname"),
            "policy_id": data.get("policyid"),
            "policy_name": data.get("policyname"),
            "session_id": data.get("sessionid"),
            "service": data.get("service"),
            "src_interface": data.get("srcintf"),
            "dst_interface": data.get("dstintf"),
        },
        "correlation_status": "pending",
        "incident": False,
    }


def append_evidence(path, evidence):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(
            evidence,
            ensure_ascii=False,
            separators=(",", ":"),
        ) + "\n")



def classify_ti_records(records):
    positive = []
    reputation = []
    no_negative = []
    unclassified = []

    for record in records:
        provider = str(record.get("provider") or "").strip().lower()
        verdict = str(record.get("verdict") or "").strip().lower()
        score = record.get("provider_score")

        # Feeds que representan IOC explícitamente listados.
        if provider in {"threatfox", "urlhaus"} and verdict == "listed":
            positive.append(record)
            continue

        # Indicador manual usado únicamente en pruebas controladas.
        if provider == "lab_manual":
            positive.append(record)
            continue

        # AbuseIPDB aporta reputación, no confirmación de compromiso.
        if provider == "abuseipdb":
            try:
                numeric_score = float(score)
            except (TypeError, ValueError):
                unclassified.append(record)
                continue

            if numeric_score > 0:
                reputation.append(record)
            elif numeric_score == 0:
                no_negative.append(record)
            else:
                unclassified.append(record)

            continue

        unclassified.append(record)

    # Si existe al menos un IOC explícito, conservar todas las fuentes
    # como contexto para correlación multi-fuente.
    if positive:
        return "positive_ti", records

    if reputation:
        return "reputation_signal", records

    if no_negative and not unclassified:
        return "known_no_negative_reputation", records

    return "known_unclassified", records


def process_line(line, cache_index, output):
    try:
        raw = json.loads(line)
    except json.JSONDecodeError:
        return "invalid_json"

    if not is_fortigate_forward_traffic(raw):
        return "ignored"

    data = raw.get("data") or {}
    dst_ip = str(data.get("dstip") or "").strip()

    if not is_public_ip(dst_ip):
        return "ignored"

    records = cache_index.get(dst_ip)
    if not records:
        return "unknown"

    classification, matches = classify_ti_records(records)

    # Destino ya consultado y sin reputación negativa vigente:
    # no generar evidencia de amenaza y no repetir lookup mientras
    # la entrada permanezca vigente en cache.
    if classification == "known_no_negative_reputation":
        return classification

    if classification == "known_unclassified":
        return classification

    evidence = build_evidence(raw, matches)
    evidence["ti_status"] = classification

    if classification == "reputation_signal":
        evidence["evidence_type"] = "threat_intelligence_reputation_signal"
        evidence["ti_match"] = False

    append_evidence(output, evidence)

    prefix = (
        "TI_POSITIVE"
        if classification == "positive_ti"
        else "TI_REPUTATION"
    )

    print(
        f"{prefix} "
        f"{evidence['src_ip']} -> "
        f"{evidence['dst_ip']}:{evidence['dst_port']} "
        f"providers={','.join(str(x.get('provider') or '') for x in matches)} "
        f"id={evidence['evidence_id']}",
        flush=True,
    )

    return classification


def main():
    parser = argparse.ArgumentParser(
        description="PEGASO IOC Matcher for FortiGate forward traffic"
    )
    parser.add_argument("--input", default=DEFAULT_INPUT)
    parser.add_argument("--cache", default=DEFAULT_CACHE)
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--state-db", default=DEFAULT_STATE_DB)
    parser.add_argument(
        "--once",
        action="store_true",
        help="Procesar lo disponible desde el ultimo offset y salir",
    )
    args = parser.parse_args()

    state_db = open_state_db(args.state_db)
    cache_index = {}
    cache_mtime = None
    stats = {
        "positive_ti": 0,
        "reputation_signal": 0,
        "known_no_negative_reputation": 0,
        "known_unclassified": 0,
        "unknown": 0,
        "ignored": 0,
        "invalid_json": 0,
        "scanned": 0,
    }

    try:
        while True:
            try:
                current_cache_mtime = os.stat(args.cache).st_mtime
            except FileNotFoundError:
                print(f"CACHE_MISSING {args.cache}", file=sys.stderr, flush=True)
                if args.once:
                    return 2
                time.sleep(2)
                continue

            if current_cache_mtime != cache_mtime:
                try:
                    cache_index = load_cache(args.cache)
                except Exception as exc:
                    print(f"CACHE_ERROR {exc}", file=sys.stderr, flush=True)
                    if args.once:
                        return 2
                    time.sleep(2)
                    continue

                cache_mtime = current_cache_mtime
                print(f"CACHE_LOADED ips={len(cache_index)}", flush=True)

            try:
                stat = os.stat(args.input)
            except FileNotFoundError:
                print(f"INPUT_MISSING {args.input}", file=sys.stderr, flush=True)
                if args.once:
                    return 2
                time.sleep(2)
                continue

            saved_inode, saved_offset = get_state(state_db, args.input)

            if saved_offset is None:
                save_state(state_db, args.input, stat.st_ino, stat.st_size)
                print(
                    f"BOOTSTRAP inode={stat.st_ino} offset={stat.st_size}",
                    flush=True,
                )
                if args.once:
                    return 0
                time.sleep(1)
                continue

            if saved_inode != stat.st_ino or stat.st_size < saved_offset:
                saved_inode = stat.st_ino
                saved_offset = 0

            with open(args.input, "r", encoding="utf-8", errors="ignore") as f:
                f.seek(saved_offset)

                while True:
                    line = f.readline()
                    if not line:
                        break
                    if not line.endswith("\n"):
                        break

                    new_offset = f.tell()
                    result = process_line(line, cache_index, args.output)
                    stats["scanned"] += 1

                    if result in stats:
                        stats[result] += 1

                    saved_offset = new_offset

            # Persistir el offset una sola vez por lote, no por cada línea.
            # archives.json puede recibir miles de eventos por minuto y un
            # COMMIT SQLite por evento hacía que --once pareciera colgado.
            save_state(
                state_db,
                args.input,
                stat.st_ino,
                saved_offset,
            )

            if args.once:
                print(
                    "STATS "
                    f"scanned={stats['scanned']} "
                    f"positive_ti={stats['positive_ti']} "
                    f"reputation_signal={stats['reputation_signal']} "
                    f"known_no_negative_reputation={stats['known_no_negative_reputation']} "
                    f"known_unclassified={stats['known_unclassified']} "
                    f"unknown={stats['unknown']} "
                    f"ignored={stats['ignored']} "
                    f"invalid_json={stats['invalid_json']}",
                    flush=True,
                )
                return 0

            time.sleep(1)

    finally:
        state_db.close()


if __name__ == "__main__":
    sys.exit(main())
