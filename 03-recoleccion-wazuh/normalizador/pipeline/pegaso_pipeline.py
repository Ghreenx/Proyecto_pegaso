#!/usr/bin/env python3

import json
import os
import sqlite3
import sys
import time
from pathlib import Path

BASE = Path("/opt/pegaso")

sys.path.insert(0, str(BASE / "wazuh" / "normalizer"))
sys.path.insert(0, str(BASE / "wazuh" / "dispatcher"))

from pegaso_normalizer import normalize_event
from pegaso_gate import route_event, add_routing
from pegaso_dispatcher import (
    ROUTES,
    open_db,
    already_sent,
    mark_sent,
    post_event,
)

ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"
STATE_DB = "/var/lib/pegaso/pipeline.db"
DISPATCH_DB = "/var/lib/pegaso/dispatcher.db"

OUTPUTS = {
    "candidate": "/tmp/pegaso-candidates-live.jsonl",
    "context": "/tmp/pegaso-context-live.jsonl",
    "health": "/tmp/pegaso-health-live.jsonl",
    "review": "/tmp/pegaso-review-live.jsonl",
}


def open_state_db():
    Path(STATE_DB).parent.mkdir(parents=True, exist_ok=True)

    db = sqlite3.connect(STATE_DB)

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
        (path,)
    ).fetchone()

    return row if row else (None, None)


def save_state(db, path, inode, offset):
    db.execute("""
        INSERT INTO file_state(path, inode, offset, updated_at)
        VALUES (?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(path) DO UPDATE SET
            inode = excluded.inode,
            offset = excluded.offset,
            updated_at = CURRENT_TIMESTAMP
    """, (path, inode, offset))

    db.commit()


def append_route(route, event):
    path = OUTPUTS.get(route)

    if not path:
        return

    with open(path, "a", encoding="utf-8") as f:
        f.write(
            json.dumps(
                event,
                ensure_ascii=False,
                separators=(",", ":")
            ) + "\n"
        )


def process_event(raw, dispatch_db):
    normalized = normalize_event(raw)

    if normalized is None:
        return "unrecognized"

    route, reason = route_event(normalized)
    routed = add_routing(normalized, route, reason)

    append_route(route, routed)

    if route not in ("candidate", "context"):
        return route

    event_id = str(
        ((routed.get("event") or {}).get("id") or "")
    ).strip()

    if not event_id:
        return "missing_id"

    if already_sent(dispatch_db, route, event_id):
        return f"{route}_already_sent"

    url = ROUTES[route]["url"]

    post_event(url, routed)
    mark_sent(dispatch_db, route, event_id)

    return f"{route}_sent"


def main():
    state_db = open_state_db()
    dispatch_db = open_db(DISPATCH_DB)

    try:
        while True:
            try:
                stat = os.stat(ALERTS_FILE)
            except FileNotFoundError:
                time.sleep(2)
                continue

            saved_inode, saved_offset = get_state(
                state_db,
                ALERTS_FILE
            )

            # Primera ejecución:
            # comenzar al final del archivo para no reprocesar
            # todo el histórico.
            if saved_offset is None:
                save_state(
                    state_db,
                    ALERTS_FILE,
                    stat.st_ino,
                    stat.st_size
                )

                print(
                    f"BOOTSTRAP inode={stat.st_ino} "
                    f"offset={stat.st_size}",
                    flush=True
                )

                time.sleep(1)
                continue

            # Rotación o truncado del alerts.json.
            if saved_inode != stat.st_ino or stat.st_size < saved_offset:
                saved_offset = 0
                saved_inode = stat.st_ino

            with open(
                ALERTS_FILE,
                "r",
                encoding="utf-8",
                errors="ignore"
            ) as f:
                f.seek(saved_offset)

                while True:
                    line = f.readline()

                    if not line:
                        break

                    # Wazuh puede estar escribiendo el último JSON todavía.
                    # Si no termina en salto de línea, no procesarlo ni
                    # avanzar el offset; se reintentará en el siguiente ciclo.
                    if not line.endswith("\n"):
                        print(
                            f"PARTIAL_LINE offset={saved_offset}; waiting",
                            flush=True
                        )
                        break

                    new_offset = f.tell()

                    try:
                        raw = json.loads(line)
                    except json.JSONDecodeError as exc:
                        print(
                            f"INVALID_JSON offset={saved_offset}: {exc}",
                            file=sys.stderr,
                            flush=True
                        )

                        save_state(
                            state_db,
                            ALERTS_FILE,
                            stat.st_ino,
                            new_offset
                        )

                        saved_offset = new_offset
                        continue

                    try:
                        result = process_event(
                            raw,
                            dispatch_db
                        )

                        print(
                            f"{result} "
                            f"wazuh_id={raw.get('id')}",
                            flush=True
                        )

                    except Exception as exc:
                        print(
                            f"DELIVERY_ERROR offset={saved_offset}: {exc}",
                            file=sys.stderr,
                            flush=True
                        )

                        # No avanzar el offset.
                        # El mismo evento se reintentará.
                        break

                    save_state(
                        state_db,
                        ALERTS_FILE,
                        stat.st_ino,
                        new_offset
                    )

                    saved_offset = new_offset

            time.sleep(1)

    finally:
        dispatch_db.close()
        state_db.close()


if __name__ == "__main__":
    main()
