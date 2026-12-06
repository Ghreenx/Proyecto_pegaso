import json
from datetime import datetime, timedelta, timezone
from collections import defaultdict

BEHAVIOR_FILE = "/opt/ndr/evidence_behavioral.jsonl"
ZEEK_NOTICE = "/opt/zeek/logs/current/notice.log"
SURICATA_EVE = "/var/log/suricata/eve.json"

OUTPUT = "/opt/ndr/correlated_evidence.jsonl"

WINDOW_MINUTES = 5


def parse_window(ts):
    return datetime.fromisoformat(
        ts.replace("Z", "+00:00")
    )


def parse_suricata_timestamp(ts):
    try:
        return datetime.strptime(
            ts,
            "%Y-%m-%dT%H:%M:%S.%f%z"
        )
    except ValueError:
        try:
            return datetime.fromisoformat(ts)
        except ValueError:
            return None


# ============================================================
# CARGAR EVIDENCIAS CONDUCTUALES
# ============================================================

evidences = []
by_ip = defaultdict(list)

with open(BEHAVIOR_FILE) as f:

    for line in f:

        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue

        start = parse_window(e["window_start"])
        end = start + timedelta(minutes=WINDOW_MINUTES)

        e["_start"] = start
        e["_end"] = end

        # Evidencias donde el host anómalo es ORIGEN
        e["zeek_source_matches"] = []
        e["suricata_source_matches"] = []

        # Eventos donde el host aparece solamente como DESTINO
        e["zeek_context_matches"] = []
        e["suricata_context_matches"] = []

        evidences.append(e)
        by_ip[e["src_ip"]].append(e)


# ============================================================
# ZEEK NOTICE
# ============================================================

try:
    with open(ZEEK_NOTICE) as f:

        for line in f:

            try:
                z = json.loads(line)
            except json.JSONDecodeError:
                continue

            ts = z.get("ts")

            if ts is None:
                continue

            dt = datetime.fromtimestamp(
                float(ts),
                timezone.utc
            )

            src = (
                z.get("src")
                or z.get("id.orig_h")
            )

            dst = (
                z.get("dst")
                or z.get("id.resp_h")
            )

            # ------------------------------------------------
            # HOST ANÓMALO COMO ORIGEN
            # ------------------------------------------------

            if src in by_ip:

                for evidence in by_ip[src]:

                    if not (
                        evidence["_start"]
                        <= dt
                        < evidence["_end"]
                    ):
                        continue

                    evidence["zeek_source_matches"].append({
                        "timestamp": dt.isoformat(),
                        "src_ip": src,
                        "dst_ip": dst,
                        "note": z.get("note"),
                        "message": z.get("msg"),
                        "port": z.get("p")
                    })

            # ------------------------------------------------
            # HOST ANÓMALO COMO DESTINO = CONTEXTO
            # ------------------------------------------------

            if dst in by_ip and dst != src:

                for evidence in by_ip[dst]:

                    if not (
                        evidence["_start"]
                        <= dt
                        < evidence["_end"]
                    ):
                        continue

                    evidence["zeek_context_matches"].append({
                        "timestamp": dt.isoformat(),
                        "src_ip": src,
                        "dst_ip": dst,
                        "note": z.get("note"),
                        "message": z.get("msg"),
                        "port": z.get("p")
                    })

except FileNotFoundError:
    pass


# ============================================================
# SURICATA
# ============================================================

try:
    with open(SURICATA_EVE) as f:

        for line in f:

            try:
                s = json.loads(line)
            except json.JSONDecodeError:
                continue

            if s.get("event_type") != "alert":
                continue

            dt = parse_suricata_timestamp(
                s.get("timestamp", "")
            )

            if dt is None:
                continue

            src = s.get("src_ip")
            dst = s.get("dest_ip")

            alert = s.get("alert", {})

            item = {
                "timestamp": dt.isoformat(),
                "src_ip": src,
                "src_port": s.get("src_port"),
                "dst_ip": dst,
                "dst_port": s.get("dest_port"),
                "signature": alert.get("signature"),
                "category": alert.get("category"),
                "severity": alert.get("severity"),
                "action": alert.get("action")
            }

            # ------------------------------------------------
            # HOST ANÓMALO COMO ORIGEN
            # ------------------------------------------------

            if src in by_ip:

                for evidence in by_ip[src]:

                    if not (
                        evidence["_start"]
                        <= dt
                        < evidence["_end"]
                    ):
                        continue

                    evidence[
                        "suricata_source_matches"
                    ].append(item.copy())

            # ------------------------------------------------
            # HOST ANÓMALO COMO DESTINO = CONTEXTO
            # ------------------------------------------------

            if dst in by_ip and dst != src:

                for evidence in by_ip[dst]:

                    if not (
                        evidence["_start"]
                        <= dt
                        < evidence["_end"]
                    ):
                        continue

                    evidence[
                        "suricata_context_matches"
                    ].append(item.copy())

except FileNotFoundError:
    pass


# ============================================================
# FUNCIONES DE DEDUPLICACIÓN
# ============================================================

def unique_suricata(matches):

    unique = {}

    for m in matches:

        key = (
            m.get("signature"),
            m.get("category"),
            m.get("severity"),
            m.get("src_ip"),
            m.get("dst_ip"),
            m.get("dst_port")
        )

        if key not in unique:

            unique[key] = {
                "signature": m.get("signature"),
                "category": m.get("category"),
                "severity": m.get("severity"),
                "src_ip": m.get("src_ip"),
                "dst_ip": m.get("dst_ip"),
                "dst_port": m.get("dst_port"),
                "count": 0
            }

        unique[key]["count"] += 1

    return list(unique.values())


def unique_zeek(matches):

    unique = {}

    for m in matches:

        key = (
            m.get("note"),
            m.get("src_ip"),
            m.get("dst_ip"),
            m.get("port")
        )

        if key not in unique:

            unique[key] = {
                "note": m.get("note"),
                "src_ip": m.get("src_ip"),
                "dst_ip": m.get("dst_ip"),
                "port": m.get("port"),
                "count": 0
            }

        unique[key]["count"] += 1

    return list(unique.values())


# ============================================================
# RESULTADOS
# ============================================================

with open(OUTPUT, "w") as f:

    for e in evidences:

        e.pop("_start", None)
        e.pop("_end", None)

        zeek_source_unique = unique_zeek(
            e["zeek_source_matches"]
        )

        suricata_source_unique = unique_suricata(
            e["suricata_source_matches"]
        )

        zeek_context_unique = unique_zeek(
            e["zeek_context_matches"]
        )

        suricata_context_unique = unique_suricata(
            e["suricata_context_matches"]
        )

        e["zeek_source_unique"] = zeek_source_unique
        e["suricata_source_unique"] = suricata_source_unique

        e["zeek_context_unique"] = zeek_context_unique
        e["suricata_context_unique"] = suricata_context_unique

        source_support = (
            len(zeek_source_unique)
            + len(suricata_source_unique)
        )

        context_support = (
            len(zeek_context_unique)
            + len(suricata_context_unique)
        )

        e["correlation"] = {

            "zeek_source_raw":
                len(e["zeek_source_matches"]),

            "zeek_source_unique":
                len(zeek_source_unique),

            "suricata_source_raw":
                len(e["suricata_source_matches"]),

            "suricata_source_unique":
                len(suricata_source_unique),

            "source_support_count":
                source_support,

            "context_support_count":
                context_support
        }

        if source_support > 0:
            e["correlation_status"] = "matched"

        elif context_support > 0:
            e["correlation_status"] = "context_only"

        else:
            e["correlation_status"] = "behavior_only"

        f.write(
            json.dumps(
                e,
                separators=(",", ":")
            )
            + "\n"
        )


# ============================================================
# RESUMEN
# ============================================================

print()
print("CORRELACION LOCAL V2")
print("====================")

print(
    "La corroboracion requiere que el host "
    "anomalo aparezca como ORIGEN."
)

print()

matched = 0
context_only = 0
behavior_only = 0


for e in sorted(
    evidences,
    key=lambda x: x["anomaly_score"],
    reverse=True
):

    c = e["correlation"]

    status = e["correlation_status"]

    if status == "matched":
        matched += 1
    elif status == "context_only":
        context_only += 1
    else:
        behavior_only += 1

    print(
        f"{e['src_ip']:16} "
        f"{e['window_start']} "
        f"score={e['anomaly_score']:.5f} "
        f"Z={c['zeek_source_raw']:3}/"
        f"{c['zeek_source_unique']:<2} "
        f"S={c['suricata_source_raw']:4}/"
        f"{c['suricata_source_unique']:<2} "
        f"CTX={c['context_support_count']:<2} "
        f"{status}"
    )


print()
print(f"Corroboradas       : {matched}")
print(f"Solo contexto      : {context_only}")
print(f"Solo comportamiento: {behavior_only}")
print()
print(f"Resultado: {OUTPUT}")
