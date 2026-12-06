#!/usr/bin/env python3

import argparse
import json
import sqlite3
import urllib.request
import urllib.error
from pathlib import Path

DEFAULT_DB = "/var/lib/pegaso/dispatcher.db"

ROUTES = {
    "candidate": {
        "file": "/tmp/pegaso-candidates.jsonl",
        "url": "http://N8N-DB:5678/webhook/pegaso/candidate",
    },
    "context": {
        "file": "/tmp/pegaso-context.jsonl",
        "url": "http://N8N-DB:5678/webhook/pegaso/context",
    },
}


def open_db(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)

    db = sqlite3.connect(path)

    db.execute("""
        CREATE TABLE IF NOT EXISTS dispatched_events (
            route TEXT NOT NULL,
            event_id TEXT NOT NULL,
            sent_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (route, event_id)
        )
    """)

    db.commit()
    return db


def already_sent(db, route, event_id):
    row = db.execute(
        """
        SELECT 1
        FROM dispatched_events
        WHERE route = ?
          AND event_id = ?
        """,
        (route, event_id),
    ).fetchone()

    return row is not None


def mark_sent(db, route, event_id):
    db.execute(
        """
        INSERT OR IGNORE INTO dispatched_events (
            route,
            event_id
        )
        VALUES (?, ?)
        """,
        (route, event_id),
    )
    db.commit()


def post_event(url, event):
    payload = json.dumps(
        event,
        ensure_ascii=False,
        separators=(",", ":")
    ).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(request, timeout=10) as response:
        status = response.getcode()
        response.read()

    if not 200 <= status < 300:
        raise RuntimeError(f"HTTP {status}")


def process_route(db, route, config, bootstrap=False):
    path = Path(config["file"])

    stats = {
        "total": 0,
        "already_sent": 0,
        "sent": 0,
        "invalid": 0,
        "missing_id": 0,
        "failed": 0,
        "bootstrapped": 0,
    }

    if not path.exists():
        print(f"{route}: archivo no existe: {path}")
        return stats

    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()

            if not line:
                continue

            stats["total"] += 1

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                stats["invalid"] += 1
                continue

            event_id = str(
                ((event.get("event") or {}).get("id") or "")
            ).strip()

            if not event_id:
                stats["missing_id"] += 1
                continue

            if already_sent(db, route, event_id):
                stats["already_sent"] += 1
                continue

            if bootstrap:
                mark_sent(db, route, event_id)
                stats["bootstrapped"] += 1
                continue

            try:
                post_event(config["url"], event)
                mark_sent(db, route, event_id)
                stats["sent"] += 1

            except Exception as exc:
                stats["failed"] += 1
                print(
                    f"ERROR route={route} "
                    f"event_id={event_id}: {exc}"
                )

    return stats


def main():
    parser = argparse.ArgumentParser(
        description="PEGASO incremental dispatcher Wazuh -> n8n"
    )

    parser.add_argument(
        "--db",
        default=DEFAULT_DB,
        help="SQLite database used for delivery state",
    )

    parser.add_argument(
        "--bootstrap",
        action="store_true",
        help="Mark current events as already processed without sending them",
    )

    args = parser.parse_args()

    db = open_db(args.db)

    try:
        for route, config in ROUTES.items():
            stats = process_route(
                db,
                route,
                config,
                bootstrap=args.bootstrap,
            )

            print(
                f"{route}: "
                f"total={stats['total']} "
                f"already_sent={stats['already_sent']} "
                f"sent={stats['sent']} "
                f"bootstrapped={stats['bootstrapped']} "
                f"failed={stats['failed']} "
                f"invalid={stats['invalid']} "
                f"missing_id={stats['missing_id']}"
            )

    finally:
        db.close()


if __name__ == "__main__":
    main()
