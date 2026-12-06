#!/usr/bin/env python3
import argparse
import ipaddress
import json
import sys
from collections import Counter
from datetime import datetime, timezone

SCHEMA_VERSION = "1.0"

PROTO_NUMBERS = {
    "1": "icmp",
    "6": "tcp",
    "17": "udp",
    "58": "icmpv6",
}

def as_int(value):
    if value is None or value == "":
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None

def as_float(value):
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None

def iso_utc_from_epoch(value):
    try:
        x = float(value)
    except (TypeError, ValueError):
        return None

    # FortiGate can emit epoch seconds or epoch nanoseconds.
    if x > 1e17:
        x /= 1e9
    elif x > 1e14:
        x /= 1e6
    elif x > 1e11:
        x /= 1e3

    try:
        return datetime.fromtimestamp(x, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None

def normalize_iso(value):
    if not value:
        return None
    s = str(value).strip()
    if not s:
        return None

    # Numeric timestamps (Zeek and some FortiGate events)
    try:
        float(s)
        return iso_utc_from_epoch(s)
    except ValueError:
        pass

    # Normalize common UTC forms.
    candidate = s.replace("Z", "+00:00")
    if len(candidate) >= 5 and candidate[-5] in ("+", "-") and candidate[-3] != ":":
        candidate = candidate[:-2] + ":" + candidate[-2:]

    try:
        dt = datetime.fromisoformat(candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        return None

def is_private(ip):
    if not ip:
        return None
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return None

def infer_direction(src_ip, dst_ip):
    s = is_private(src_ip)
    d = is_private(dst_ip)
    if s is None or d is None:
        return None
    if s and not d:
        return "outbound"
    if not s and d:
        return "inbound"
    if s and d:
        return "internal"
    return "external"

def source_site_from_agent(agent_name):
    name = (agent_name or "").lower()
    if "p14" in name or "14" in name:
        return "p14"
    if "p5" in name or "5" in name:
        return "p5"
    return None

def classify(event):
    data = event.get("data") or {}
    rule = event.get("rule") or {}
    groups = rule.get("groups") or []
    agent = event.get("agent") or {}
    location = str(event.get("location") or "")

    devname = data.get("devname")
    if devname == "FortiGate-40F":
        return "fortigate", "p5"
    if devname == "ROYAL_CENTER":
        return "fortigate", "p14"

    if str(rule.get("id")) == "100200" or data.get("evidence_type") == "behavioral_anomaly":
        return "behavioral", data.get("site") or source_site_from_agent(agent.get("name"))

    if "suricata" in groups or location.endswith("/suricata/eve.json"):
        return "suricata", source_site_from_agent(agent.get("name"))

    if "zeek" in groups or "/zeek/" in location:
        return "zeek", source_site_from_agent(agent.get("name"))

    return None, None

def event_time(event, family):
    data = event.get("data") or {}

    if family == "fortigate":
        value = normalize_iso(data.get("eventtime"))
        if value:
            return value
    elif family == "suricata":
        value = normalize_iso(data.get("timestamp"))
        if value:
            return value
    elif family == "zeek":
        value = normalize_iso(data.get("ts"))
        if value:
            return value
    elif family == "behavioral":
        value = normalize_iso(data.get("window_start"))
        if value:
            return value

    return normalize_iso(event.get("timestamp"))

def fortigate_extension(data):
    keys = [
        "devid", "devname", "type", "subtype", "eventtype", "logid",
        "policyid", "poluuid", "sessionid", "vd", "srcintf", "srcintfrole",
        "dstintf", "dstintfrole", "service", "app", "appid", "appcat",
        "applist", "apprisk", "hostname", "url", "msg", "trandisp",
        "transip", "transport", "sentbyte", "rcvdbyte", "sentpkt",
        "duration", "srccountry", "dstcountry", "profile", "reqtype",
        "crlevel", "crscore", "craction",
        # v1.1: datos de la detección del antivirus
        "virus", "dtype", "ref", "filename", "quarskip"
    ]
    return {k: data.get(k) for k in keys if k in data}

def suricata_extension(data):
    alert = data.get("alert") or {}
    flow = data.get("flow") or {}
    return {
        "flow_id": data.get("flow_id"),
        "in_iface": data.get("in_iface"),
        "event_type": data.get("event_type"),
        "pkt_src": data.get("pkt_src"),
        "direction_raw": data.get("direction"),
        "signature_id": as_int(alert.get("signature_id")),
        "gid": as_int(alert.get("gid")),
        "rev": as_int(alert.get("rev")),
        "metadata": alert.get("metadata"),
        "flow": {
            "pkts_toserver": as_int(flow.get("pkts_toserver")),
            "pkts_toclient": as_int(flow.get("pkts_toclient")),
            "bytes_toserver": as_int(flow.get("bytes_toserver")),
            "bytes_toclient": as_int(flow.get("bytes_toclient")),
            "start": normalize_iso(flow.get("start")),
        },
        "vlan": data.get("vlan"),
    }

def zeek_extension(data):
    keys = [
        "uid", "note", "msg", "sub", "actions", "email_dest",
        "suppress_for", "fuid", "src", "dst", "p",
        "query", "qtype", "qtype_name", "rcode", "rcode_name",
        "trans_id", "rejected"
    ]
    return {k: data.get(k) for k in keys if k in data}

def behavioral_extension(data):
    return {
        "evidence_id": data.get("evidence_id"),
        "evidence_type": data.get("evidence_type"),
        "source_module": data.get("source_module"),
        "model": data.get("model"),
        "window_start": normalize_iso(data.get("window_start")),
        "anomaly_score": as_float(data.get("anomaly_score")),
        "decision_function": as_float(data.get("decision_function")),
        "correlation_status": data.get("correlation_status"),
        "incident": data.get("incident"),
        "features": data.get("features"),
        "destinos": data.get("destinos"),
        "puertos": data.get("puertos"),
    }

def normalize_event(event, include_raw=False):
    family, site = classify(event)
    if family is None:
        return None

    data = event.get("data") or {}
    rule = event.get("rule") or {}
    agent = event.get("agent") or {}
    manager = event.get("manager") or {}

    src_ip = src_port = dst_ip = dst_port = None
    transport = application = direction = None
    direction_source = None
    action = None
    signature = category = source_severity = None
    extensions = {}

    if family == "fortigate":
        src_ip = data.get("srcip")
        src_port = as_int(data.get("srcport"))
        dst_ip = data.get("dstip")
        dst_port = as_int(data.get("dstport"))
        proto = str(data.get("proto")) if data.get("proto") is not None else None
        transport = PROTO_NUMBERS.get(proto, proto.lower() if proto else None)
        application = data.get("app") or data.get("service")
        action = data.get("action")
        signature = data.get("msg")
        if data.get("virus"):  # v1.1: el nombre del virus, a la vista en la firma ("File is infected." no dice cuál)
            signature = f"{signature} ({data.get('virus')})" if signature else data.get("virus")
        category = ".".join(x for x in [data.get("type"), data.get("subtype"), data.get("eventtype")] if x)
        source_severity = data.get("level")
        direction = data.get("direction")
        if direction:
            direction_source = "vendor"
        elif data.get("srcintfrole") == "lan" and data.get("dstintfrole") == "wan":
            direction, direction_source = "outbound", "interface_role"
        elif data.get("srcintfrole") == "wan" and data.get("dstintfrole") == "lan":
            direction, direction_source = "inbound", "interface_role"
        extensions["fortigate"] = fortigate_extension(data)
        event_class = f"firewall.{data.get('type') or 'event'}"
        source = {
            "type": "firewall",
            "vendor": "Fortinet",
            "product": "FortiGate",
            "site": site,
            "sensor": data.get("devname"),
        }

    elif family == "suricata":
        alert = data.get("alert") or {}
        src_ip = data.get("src_ip")
        src_port = as_int(data.get("src_port"))
        dst_ip = data.get("dest_ip")
        dst_port = as_int(data.get("dest_port"))
        transport = str(data.get("proto")).lower() if data.get("proto") else None
        application = data.get("app_proto")
        action = alert.get("action")
        signature = alert.get("signature")
        category = alert.get("category")
        source_severity = as_int(alert.get("severity"))
        extensions["suricata"] = suricata_extension(data)
        event_class = "ids.alert"
        source = {
            "type": "ids",
            "vendor": "OISF",
            "product": "Suricata",
            "site": site,
            "sensor": agent.get("name"),
        }

    elif family == "zeek":
        zeek_id = data.get("id") if isinstance(data.get("id"), dict) else {}

        src_ip = data.get("id.orig_h") or zeek_id.get("orig_h") or data.get("src")
        src_port = as_int(data.get("id.orig_p") or zeek_id.get("orig_p"))
        dst_ip = data.get("id.resp_h") or zeek_id.get("resp_h") or data.get("dst")
        dst_port = as_int(data.get("id.resp_p") or zeek_id.get("resp_p") or data.get("p"))
        transport = str(data.get("proto")).lower() if data.get("proto") else None
        signature = data.get("note")

        # CaptureLoss is sensor-health telemetry, not a network event tied
        # to a specific source host. DNS telemetry is normalized separately
        # from Zeek notices so it can be used as correlation evidence.
        note = str(data.get("note") or "")
        if note.startswith("CaptureLoss::"):
            category = "zeek.capture_loss"
            event_class = "sensor.health"
        elif data.get("query"):
            category = "zeek.dns"
            event_class = "network.dns"
            application = "dns"
        else:
            category = "zeek.notice"
            event_class = "network.notice"

        extensions["zeek"] = zeek_extension(data)
        source = {
            "type": "network_monitor",
            "vendor": "Zeek Project",
            "product": "Zeek",
            "site": site,
            "sensor": agent.get("name"),
        }

    else:
        src_ip = data.get("src_ip")
        source_severity = None
        extensions["behavioral"] = behavioral_extension(data)
        event_class = "behavioral_anomaly"
        source = {
            "type": "behavioral_analytics",
            "vendor": "PEGASO",
            "product": "Isolation Forest",
            "site": site,
            "sensor": agent.get("name"),
        }

    if not direction:
        direction = infer_direction(src_ip, dst_ip)
        if direction:
            direction_source = "inferred_ip_scope"

    dns_query = None
    dns_rrtype = None
    dns_resolver_ip = None
    observables = []

    if family == "suricata":
        dns = data.get("dns") or {}
        queries = dns.get("query") or []

        if isinstance(queries, dict):
            queries = [queries]

        if isinstance(queries, list) and queries:
            first_query = queries[0] or {}
            dns_query = first_query.get("rrname")
            dns_rrtype = first_query.get("rrtype")
            dns_resolver_ip = dst_ip

            if dns_query:
                observables.append({
                    "type": "domain",
                    "value": dns_query,
                    "role": "queried_domain"
                })

    elif family == "zeek" and data.get("query"):
        dns_query = data.get("query")
        dns_rrtype = data.get("qtype_name") or data.get("qtype")
        dns_resolver_ip = dst_ip

        observables.append({
            "type": "domain",
            "value": dns_query,
            "role": "queried_domain"
        })

    normalized = {
        "schema_version": SCHEMA_VERSION,
        "event": {
            "id": data.get("evidence_id") or event.get("id"),
            "time": event_time(event, family),
            "class": event_class,
            "action": action,
        },
        "source": source,
        "src": {
            "ip": src_ip,
            "port": src_port,
            "zone": data.get("srcintfrole") if family == "fortigate" else None,
        },
        "dst": {
            "ip": dst_ip,
            "port": dst_port,
            "zone": data.get("dstintfrole") if family == "fortigate" else None,
        },
        "network": {
            "transport": transport,
            "application": application,
            "direction": direction,
            "direction_source": direction_source,
            # #3: se preserva el Community ID cuando el sensor lo emite (Suricata eve.json y Zeek
            # conn/notice lo traen como 'community_id' si está habilitado). Clave cruzada de flujo.
            "community_id": data.get("community_id"),
        },
        "dns": {
            "query": dns_query,
            "rrtype": dns_rrtype,
            "resolver_ip": dns_resolver_ip,
        },
        "observables": observables,
        "detection": {
            "signature": signature,
            "category": category,
            "source_severity": source_severity,
        },
        "wazuh": {
            "alert_id": event.get("id"),
            "rule_id": str(rule.get("id")) if rule.get("id") is not None else None,
            "level": as_int(rule.get("level")),
            "groups": rule.get("groups") or [],
            "manager": manager.get("name"),
            "agent_id": agent.get("id"),
            "agent_name": agent.get("name"),
            "location": event.get("location"),
        },
        "provenance": {
            "original_source": family,
            "normalizer": "pegaso_normalizer",
            "normalizer_version": SCHEMA_VERSION,
        },
        "extensions": extensions,
    }

    missing = []
    if not normalized["event"]["time"]:
        missing.append("event.time")
    if not normalized["source"]["type"]:
        missing.append("source.type")
    requires_src_ip = (
        family in ("fortigate", "suricata")
        or (family == "zeek" and event_class != "sensor.health")
    )
    if requires_src_ip and not normalized["src"]["ip"]:
        missing.append("src.ip")

    normalized["normalization"] = {
        "status": "ok" if not missing else "partial",
        "missing": missing,
    }

    if include_raw:
        normalized["raw"] = event

    return normalized

def iter_json_lines(path):
    if path == "-":
        handle = sys.stdin
    else:
        handle = open(path, "r", encoding="utf-8", errors="ignore")

    try:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue
    finally:
        if handle is not sys.stdin:
            handle.close()

def main():
    parser = argparse.ArgumentParser(description="PEGASO canonical normalizer for Wazuh alerts")
    parser.add_argument("--input", default="-", help="JSONL input file or - for stdin")
    parser.add_argument("--output", default="-", help="JSONL output file or - for stdout")
    parser.add_argument("--limit", type=int, default=0, help="Maximum recognized events to emit (0 = unlimited)")
    parser.add_argument("--include-raw", action="store_true", help="Include original Wazuh event in raw")
    parser.add_argument("--stats", action="store_true", help="Print normalization statistics to stderr")
    args = parser.parse_args()

    out = sys.stdout if args.output == "-" else open(args.output, "w", encoding="utf-8")

    stats = Counter()
    emitted = 0

    try:
        for event in iter_json_lines(args.input):
            family, _ = classify(event)
            if family is None:
                stats["unrecognized"] += 1
                continue

            normalized = normalize_event(event, include_raw=args.include_raw)
            stats["recognized"] += 1
            stats[f"source.{family}"] += 1
            stats[f"status.{normalized['normalization']['status']}"] += 1

            out.write(json.dumps(normalized, ensure_ascii=False, separators=(",", ":")) + "\n")
            emitted += 1

            if args.limit and emitted >= args.limit:
                break
    finally:
        if out is not sys.stdout:
            out.close()

    if args.stats:
        print("PEGASO NORMALIZER STATS", file=sys.stderr)
        for key in sorted(stats):
            print(f"{key}: {stats[key]}", file=sys.stderr)

if __name__ == "__main__":
    main()
