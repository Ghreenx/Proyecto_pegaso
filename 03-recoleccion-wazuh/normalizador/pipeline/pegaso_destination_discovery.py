#!/usr/bin/env python3

import hashlib
import json
import ipaddress
import os
import sqlite3
from datetime import datetime

import requests


# ============================================================
# CONFIGURACIÓN
# ============================================================

ARCHIVES = "/var/ossec/logs/archives/archives.json"
STATE_DB = "/var/lib/pegaso/destination_discovery.db"

DISCOVERY_URL = (
    "http://N8N-DB:5678/webhook/pegaso/discovery"
)

# Política inicial de deduplicación por flujo.
FLOW_WINDOW_SECONDS = 60

# PILOTO:
# máximo 5 eventos enviados a n8n por ejecución.
MAX_POSTS_PER_RUN = 500

REQUEST_TIMEOUT = 5


RFC1918 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


# ============================================================
# VALIDACIÓN DE DIRECCIONES IP
# ============================================================

def is_public_ip(value):
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def is_internal_ip(value):
    try:
        ip = ipaddress.ip_address(value)

        return any(
            ip in network
            for network in RFC1918
        )

    except ValueError:
        return False


# ============================================================
# PROTOCOLO IP
# ============================================================

def transport_from_proto(proto):
    proto = str(proto)

    if proto == "1":
        return "icmp"

    if proto == "6":
        return "tcp"

    if proto == "17":
        return "udp"

    if proto == "58":
        return "icmpv6"

    return f"ip-proto-{proto}"


# ============================================================
# NORMALIZACIÓN DEL EVENTO FORTIGATE
# ============================================================

def build_event(event):
    data = event.get("data", {})

    # Solo eventos de tráfico.
    if data.get("type") != "traffic":
        return None

    # Solo tráfico forward.
    if data.get("subtype") != "forward":
        return None

    src_ip = data.get("srcip")
    dst_ip = data.get("dstip")

    if not src_ip or not dst_ip:
        return None

    # Solo comunicaciones iniciadas desde redes RFC1918.
    if not is_internal_ip(src_ip):
        return None

    # Solo destinos públicos.
    if not is_public_ip(dst_ip):
        return None

    session_id = data.get("sessionid")
    device_id = data.get("devid")

    if not session_id or not device_id:
        return None

    transport = transport_from_proto(
        data.get("proto")
    )

    src_port = (
        int(data["srcport"])
        if data.get("srcport")
        else None
    )

    dst_port = (
        int(data["dstport"])
        if data.get("dstport")
        else None
    )

    # ICMP no utiliza puertos TCP/UDP.
    # Evitamos generar IDs terminados en ":None".
    dst_port_id = (
        str(dst_port)
        if dst_port is not None
        else "noport"
    )

    source_event_id = (
        f"fortigate:{device_id}:"
        f"{session_id}:"
        f"{src_ip}:"
        f"{dst_ip}:"
        f"{dst_port_id}:"
        f"{transport}"
    )

    return {
        "source": "FortiGate",

        "source_event_id": source_event_id,

        "event_time": event.get("timestamp"),

        "src_ip": src_ip,
        "src_port": src_port,

        "dst_ip": dst_ip,
        "dst_port": dst_port,

        "transport": transport,

        "firewall_action": data.get("action"),

        "session_id": session_id,

        "device_id": device_id,
        "device_name": data.get("devname"),

        "src_interface": data.get("srcintf"),
        "dst_interface": data.get("dstintf"),

        "policy_id": data.get("policyid"),
    }


# ============================================================
# REFERENCIA AL REGISTRO ORIGINAL EN ARCHIVES.JSON
#
# archives.json no se indexa en Wazuh Indexer y sus archivos
# diarios no se conservan siempre, así que el evento enviado a
# n8n lleva la referencia exacta del registro de origen:
#
# - archive_id / archive_timestamp: campos "id" y "timestamp"
#   del registro de Wazuh.
# - archive_offset: byte donde empieza la línea dentro del
#   archivo leído (sigue valiendo en el archivo diario rotado,
#   una vez descomprimido).
# - archive_sha256: sha256 de los bytes exactos de la línea,
#   sin el salto de línea final.
# - archive_record: el texto de la línea. n8n solo lo conserva
#   en los eventos TI positivos (candidate). Es None si la
#   línea no es UTF-8 válido, para no enviar un texto alterado.
# ============================================================

def archive_reference(event, raw_line, line_start):
    line_bytes = raw_line[:-1]

    try:
        record_text = line_bytes.decode("utf-8")

    except UnicodeDecodeError:
        record_text = None

    return {
        "archive_id": event.get("id"),
        "archive_timestamp": event.get("timestamp"),

        "archive_file": ARCHIVES,
        "archive_offset": line_start,

        "archive_sha256": hashlib.sha256(
            line_bytes
        ).hexdigest(),

        "archive_record": record_text,
    }


# ============================================================
# BASE LOCAL DE ESTADO
# ============================================================

def init_db():
    os.makedirs(
        os.path.dirname(STATE_DB),
        exist_ok=True
    )

    conn = sqlite3.connect(STATE_DB)

    # Offset incremental dentro de archives.json.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            inode INTEGER,
            offset INTEGER NOT NULL DEFAULT 0
        )
    """)

    conn.execute("""
        INSERT OR IGNORE INTO state (
            id,
            inode,
            offset
        )
        VALUES (
            1,
            NULL,
            0
        )
    """)

    # Eventos/sesiones FortiGate ya consumidos.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS seen_events (
            source_event_id TEXT PRIMARY KEY,
            first_seen TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Última observación de cada flujo.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS seen_flows (
            flow_key TEXT PRIMARY KEY,
            last_seen REAL NOT NULL
        )
    """)

    conn.commit()

    return conn


def get_state(conn):
    row = conn.execute("""
        SELECT
            inode,
            offset
        FROM state
        WHERE id = 1
    """).fetchone()

    return row[0], row[1]


def save_state(conn, inode, offset):
    conn.execute("""
        UPDATE state
        SET
            inode = ?,
            offset = ?
        WHERE id = 1
    """, (
        inode,
        offset
    ))

    conn.commit()


# ============================================================
# DEDUPLICACIÓN NIVEL 1
# source_event_id / sesión
# ============================================================

def already_seen(conn, source_event_id):
    row = conn.execute("""
        SELECT 1
        FROM seen_events
        WHERE source_event_id = ?
    """, (
        source_event_id,
    )).fetchone()

    return row is not None


def mark_seen(conn, source_event_id):
    conn.execute("""
        INSERT OR IGNORE INTO seen_events (
            source_event_id
        )
        VALUES (?)
    """, (
        source_event_id,
    ))


# ============================================================
# FECHA / HORA
# ============================================================

def event_epoch(event_time):
    if not event_time:
        return None

    # Formato observado realmente en Wazuh:
    #
    # 2026-10-12T23:38:45.318+0000
    #
    # También permitimos timestamp sin microsegundos.

    formats = (
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
    )

    # Compatibilidad si alguna fuente usa Z.
    if event_time.endswith("Z"):
        event_time = event_time[:-1] + "+0000"

    for fmt in formats:
        try:
            return datetime.strptime(
                event_time,
                fmt
            ).timestamp()

        except ValueError:
            continue

    return None


# ============================================================
# DEDUPLICACIÓN NIVEL 2
#
# device_id
# + src_ip
# + dst_ip
# + dst_port
# + transport
#
# ventana inicial: 60 segundos
# ============================================================

def build_flow_key(discovery):
    dst_port = discovery.get("dst_port")

    dst_port_key = (
        str(dst_port)
        if dst_port is not None
        else "noport"
    )

    return (
        f"{discovery.get('device_id')}|"
        f"{discovery.get('src_ip')}|"
        f"{discovery.get('dst_ip')}|"
        f"{dst_port_key}|"
        f"{discovery.get('transport')}"
    )


def evaluate_flow(conn, discovery):
    timestamp = event_epoch(
        discovery.get("event_time")
    )

    # Si la hora no puede interpretarse,
    # preferimos no eliminar el evento.
    if timestamp is None:
        return False, None, None

    key = build_flow_key(discovery)

    row = conn.execute("""
        SELECT last_seen
        FROM seen_flows
        WHERE flow_key = ?
    """, (
        key,
    )).fetchone()

    # Primera observación del flujo.
    if row is None:
        return False, key, timestamp

    last_seen = float(row[0])

    delta = timestamp - last_seen

    # Evento fuera de orden.
    # No retrocedemos el estado del flujo.
    if delta < 0:
        return True, key, timestamp

    # Mismo flujo dentro de la ventana.
    if delta < FLOW_WINDOW_SECONDS:
        return True, key, timestamp

    # La ventana ya expiró.
    return False, key, timestamp


def update_flow(conn, key, timestamp):
    if key is None or timestamp is None:
        return

    conn.execute("""
        INSERT INTO seen_flows (
            flow_key,
            last_seen
        )
        VALUES (?, ?)

        ON CONFLICT(flow_key)
        DO UPDATE SET
            last_seen = excluded.last_seen
    """, (
        key,
        timestamp
    ))


# ============================================================
# ENVÍO A N8N
# ============================================================

DISCOVERY_SESSION = requests.Session()


def send_to_discovery(discovery):
    try:
        response = DISCOVERY_SESSION.post(
            DISCOVERY_URL,
            json=discovery,
            timeout=REQUEST_TIMEOUT
        )

    except requests.RequestException as exc:
        return False, None, str(exc)

    success = (
        200 <= response.status_code < 300
    )

    return (
        success,
        response.status_code,
        response.text[:500]
    )


# ============================================================
# PROCESAMIENTO PRINCIPAL
# ============================================================

def main():
    conn = init_db()

    stat = os.stat(ARCHIVES)

    current_inode = stat.st_ino
    current_size = stat.st_size

    stored_inode, stored_offset = get_state(conn)

    # archives.json fue rotado.
    if stored_inode != current_inode:
        stored_offset = 0

    # archives.json fue truncado.
    if stored_offset > current_size:
        stored_offset = 0

    sent = 0
    session_duplicates = 0
    flow_suppressed = 0
    ignored = 0
    invalid_json = 0
    send_errors = 0

    final_offset = stored_offset

    with open(
        ARCHIVES,
        "rb"
    ) as f:

        f.seek(stored_offset)

        while True:
            line_start = f.tell()

            raw_line = f.readline()

            next_offset = f.tell()

            if not raw_line:
                break

            # Wazuh puede estar escribiendo la última línea.
            # No avanzamos sobre una línea incompleta.
            if not raw_line.endswith(b"\n"):
                final_offset = line_start
                break

            try:
                line = raw_line.decode(
                    "utf-8",
                    errors="ignore"
                )

                event = json.loads(line)

            except json.JSONDecodeError:
                invalid_json += 1
                final_offset = next_offset
                continue

            discovery = build_event(event)

            if not discovery:
                ignored += 1
                final_offset = next_offset
                continue

            source_event_id = discovery[
                "source_event_id"
            ]

            # ==================================================
            # NIVEL 1
            # MISMO EVENTO / SESIÓN YA PROCESADO
            # ==================================================

            if already_seen(
                conn,
                source_event_id
            ):
                session_duplicates += 1
                final_offset = next_offset
                continue

            # ==================================================
            # NIVEL 2
            # MISMO FLUJO DENTRO DE 60 SEGUNDOS
            # ==================================================

            suppressed, key, timestamp = (
                evaluate_flow(
                    conn,
                    discovery
                )
            )

            if suppressed:
                # La sesión ya fue evaluada por PEGASO,
                # aunque no sea enviada a n8n.
                mark_seen(
                    conn,
                    source_event_id
                )

                flow_suppressed += 1

                final_offset = next_offset

                continue

            # ==================================================
            # EVENTO ÚTIL
            # ENVÍO A DESTINATION DISCOVERY
            # ==================================================

            discovery.update(
                archive_reference(
                    event,
                    raw_line,
                    line_start
                )
            )

            success, status, response_text = (
                send_to_discovery(
                    discovery
                )
            )

            if not success:
                send_errors += 1

                print(
                    f"POST_ERROR "
                    f"status={status} "
                    f"event={source_event_id} "
                    f"response={response_text}"
                )

                # IMPORTANTE:
                # no avanzamos el offset sobre el evento.
                # La próxima ejecución vuelve a intentarlo.
                final_offset = line_start

                break

            # Solo después de HTTP 2xx consideramos
            # el evento correctamente entregado.
            mark_seen(
                conn,
                source_event_id
            )

            update_flow(
                conn,
                key,
                timestamp
            )

            sent += 1

            final_offset = next_offset

            # El registro original no se escribe en el journal.
            print(
                "SENT "
                + json.dumps(
                    {
                        k: v
                        for k, v in discovery.items()
                        if k != "archive_record"
                    },
                    ensure_ascii=False
                )
            )

            print(
                f"HTTP "
                f"status={status} "
                f"response={response_text}"
            )

            # Piloto controlado.
            if sent >= MAX_POSTS_PER_RUN:
                break

    # ========================================================
    # PERSISTENCIA DEL OFFSET
    # ========================================================

    save_state(
        conn,
        current_inode,
        final_offset
    )

    conn.commit()
    conn.close()

    # ========================================================
    # ESTADÍSTICAS
    # ========================================================

    print(
        f"STATS "
        f"sent={sent} "
        f"session_duplicates={session_duplicates} "
        f"flow_suppressed={flow_suppressed} "
        f"ignored={ignored} "
        f"invalid_json={invalid_json} "
        f"send_errors={send_errors}"
    )


if __name__ == "__main__":
    main()
