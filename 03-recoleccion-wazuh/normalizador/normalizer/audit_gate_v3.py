#!/usr/bin/env python3
import argparse
import json
from collections import Counter

NOISE_SURICATA_CATEGORIES = {
    "Generic Protocol Command Decode",
    "Not Suspicious Traffic",
}

NOISE_SURICATA_SIGNATURE_PREFIXES = (
    "SURICATA STREAM ",
    "SURICATA HTTP unable to match response to request",
    "SURICATA TCP option invalid length",
    "SURICATA HTTP METHOD terminated by non-compliant character",
    "SURICATA Applayer Wrong direction first Data",
    "SURICATA HTTP request field missing colon",
    "SURICATA UDPv4 invalid checksum",
    "ET INFO Session Traversal Utilities for NAT",
    "ET INFO Spotify P2P Client",
)

CONTEXT_SURICATA_SIGNATURE_PREFIXES = (
    "ET INFO External IP Lookup Domain",
    "ET INFO Possible Kali Linux hostname",
    "ET REMOTE_ACCESS ",
    "ET FILE_SHARING ",
    "ET INFO Observed Telegram Domain",
)

CANDIDATE_SURICATA_CATEGORIES = {
    "Potentially Bad Traffic",
    "A Network Trojan was detected",
    "Attempted Administrator Privilege Gain",
    "Attempted User Privilege Gain",
    "Executable code was detected",
    "Web Application Attack",
    "Malware Command and Control Activity Detected",
}

CANDIDATE_SIGNATURE_TERMS = (
    "MALWARE",
    "TROJAN",
    "EXPLOIT",
    "RANSOMWARE",
    "COMMAND AND CONTROL",
    "COMMAND-AND-CONTROL",
    " C2 ",
    "BOTNET",
    "BACKDOOR",
    "SHELLCODE",
    "PHISHING",
    "CREDENTIAL",
)

def route_event(event):
    source = (event.get("source") or {}).get("type")
    event_class = (event.get("event") or {}).get("class")
    action = str((event.get("event") or {}).get("action") or "").lower()
    detection = event.get("detection") or {}
    extensions = event.get("extensions") or {}
    wazuh = event.get("wazuh") or {}
    src = event.get("src") or {}
    dst = event.get("dst") or {}

    if source == "behavioral_analytics":
        return "candidate", "behavioral_anomaly"

    if event_class == "sensor.health":
        return "health", "sensor_health"

    if source == "ids":
        category = str(detection.get("category") or "")
        signature = str(detection.get("signature") or "")
        sig_upper = signature.upper()

        if category in NOISE_SURICATA_CATEGORIES:
            return "suppress", f"suricata_noise_category:{category}"

        if signature.startswith(NOISE_SURICATA_SIGNATURE_PREFIXES):
            return "suppress", "suricata_known_noisy_signature"

        if signature.startswith(CONTEXT_SURICATA_SIGNATURE_PREFIXES):
            return "context", "suricata_informational_context"

        if src.get("ip") == "0.0.0.0" or dst.get("ip") == "255.255.255.255":
            return "context", "suricata_broadcast_bootstrap_context"

        if category in CANDIDATE_SURICATA_CATEGORIES:
            return "candidate", f"suricata_category:{category}"

        if any(term in sig_upper for term in CANDIDATE_SIGNATURE_TERMS):
            return "candidate", "suricata_threat_term"

        return "context", "suricata_context"

    if source == "firewall":
        fg = extensions.get("fortigate") or {}
        fg_type = str(fg.get("type") or "").lower()
        fg_subtype = str(fg.get("subtype") or "").lower()
        eventtype = str(fg.get("eventtype") or "").lower()
        crscore = fg.get("crscore")
        crlevel = str(fg.get("crlevel") or "").lower()

        if eventtype == "ftgd_err":
            return "context", "fortigate_rating_error_context"

        try:
            crscore_num = int(float(crscore)) if crscore is not None else None
        except (TypeError, ValueError):
            crscore_num = None

        # A blocked/denied event with a high FortiGate risk score is valuable
        # context, but does not open an incident by itself because enforcement
        # already prevented the observed flow.
        high_forti_risk = (
            (crscore_num is not None and crscore_num >= 30)
            or crlevel in {"critical", "high"}
        )

        if high_forti_risk:
            if action in {"deny", "blocked"}:
                return "context", "fortigate_high_risk_blocked_context"
            return "candidate", "fortigate_high_risk_allowed_candidate"

        if action in {"deny", "blocked"}:
            return "context", f"fortigate_{action}_context"

        if fg_type == "utm" or fg_subtype in {"app-ctrl", "webfilter", "dns"}:
            return "context", "fortigate_utm_context"

        return "context", "fortigate_context"

    if source == "network_monitor":
        note = str((extensions.get("zeek") or {}).get("note") or "")
        if note.startswith("CaptureLoss::"):
            return "health", "zeek_capture_loss"
        return "context", "zeek_notice_context"

    if int(wazuh.get("level") or 0) >= 7:
        return "review", "wazuh_high_level_unclassified"

    return "review", "unclassified_source"


def main():
    parser = argparse.ArgumentParser(description="Audit PEGASO pre-n8n routing gate v3")
    parser.add_argument("--input", required=True, help="Normalized PEGASO JSONL")
    parser.add_argument("--examples", type=int, default=5)
    args = parser.parse_args()

    routes = Counter()
    reasons = Counter()
    by_source_route = Counter()
    examples = {}

    with open(args.input, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            route, reason = route_event(event)
            source = (event.get("source") or {}).get("type") or "unknown"

            routes[route] += 1
            reasons[reason] += 1
            by_source_route[(source, route)] += 1

            key = (route, reason)
            examples.setdefault(key, [])
            if len(examples[key]) < args.examples:
                examples[key].append({
                    "source": source,
                    "event_class": (event.get("event") or {}).get("class"),
                    "signature": (event.get("detection") or {}).get("signature"),
                    "category": (event.get("detection") or {}).get("category"),
                    "source_severity": (event.get("detection") or {}).get("source_severity"),
                    "wazuh_level": (event.get("wazuh") or {}).get("level"),
                    "src_ip": (event.get("src") or {}).get("ip"),
                    "dst_ip": (event.get("dst") or {}).get("ip"),
                    "dns_query": (event.get("dns") or {}).get("query"),
                    "observables": event.get("observables") or [],
                })

    total = sum(routes.values())

    print("PEGASO PRE-N8N GATE AUDIT V3")
    print("=============================")
    print(f"total: {total}")

    print("\nROUTES")
    for route, count in routes.most_common():
        pct = (count / total * 100) if total else 0
        print(f"{count:8}  {pct:6.2f}%  {route}")

    print("\nSOURCE x ROUTE")
    for (source, route), count in sorted(by_source_route.items()):
        print(f"{count:8}  {source:24} -> {route}")

    print("\nTOP REASONS")
    for reason, count in reasons.most_common(30):
        print(f"{count:8}  {reason}")

    print("\nCANDIDATE EXAMPLES")
    shown = 0
    for (route, reason), rows in examples.items():
        if route != "candidate":
            continue
        print(f"--- {reason} ---")
        for row in rows:
            print(json.dumps(row, ensure_ascii=False))
            shown += 1
            if shown >= 20:
                return

if __name__ == "__main__":
    main()
