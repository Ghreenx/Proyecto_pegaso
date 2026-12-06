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

CANDIDATE_SURICATA_CATEGORIES = {
    "Potentially Bad Traffic",
    "Device Retrieving External IP Address Detected",
    "Potential Corporate Privacy Violation",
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
    detection = event.get("detection") or {}
    extensions = event.get("extensions") or {}
    wazuh = event.get("wazuh") or {}

    # Behavioral evidence should be able to trigger correlation.
    if source == "behavioral_analytics":
        return "candidate", "behavioral_anomaly"

    # Sensor-health telemetry is useful operationally but should not open incidents.
    if event_class == "sensor.health":
        return "health", "sensor_health"

    if source == "ids":
        category = str(detection.get("category") or "")
        signature = str(detection.get("signature") or "")
        severity = detection.get("source_severity")
        sig_upper = signature.upper()

        try:
            severity_num = int(severity) if severity is not None else None
        except (TypeError, ValueError):
            severity_num = None

        if severity_num is not None and severity_num <= 2:
            return "candidate", f"suricata_severity_{severity_num}"

        if category in CANDIDATE_SURICATA_CATEGORIES:
            return "candidate", f"suricata_category:{category}"

        if any(term in sig_upper for term in CANDIDATE_SIGNATURE_TERMS):
            return "candidate", "suricata_threat_term"

        if category in NOISE_SURICATA_CATEGORIES:
            return "suppress", f"suricata_noise_category:{category}"

        if signature.startswith(NOISE_SURICATA_SIGNATURE_PREFIXES):
            return "suppress", "suricata_known_noisy_signature"

        # Remote access, file-sharing, DNS observations, etc. stay available
        # as correlation context but do not trigger an incident by themselves.
        return "context", "suricata_context"

    if source == "firewall":
        fg = extensions.get("fortigate") or {}
        action = str((event.get("event") or {}).get("action") or "").lower()
        fg_type = str(fg.get("type") or "").lower()
        fg_subtype = str(fg.get("subtype") or "").lower()
        eventtype = str(fg.get("eventtype") or "").lower()
        level = str(detection.get("source_severity") or "").lower()

        # FortiGate stays as high-value correlation context in v1.
        # Do not promote ftgd_err/rating errors simply because Wazuh says level 6.
        if eventtype == "ftgd_err":
            return "context", "fortigate_rating_error_context"

        # A warning from the firewall is worth retaining as stronger context,
        # but it still does not become final risk by itself.
        if level in {"warning", "critical", "alert", "emergency"}:
            return "candidate", f"fortigate_source_level:{level}"

        if fg_type == "traffic" and action in {"deny", "blocked"}:
            return "context", f"fortigate_traffic_{action}"

        if fg_type == "utm" or fg_subtype in {"app-ctrl", "webfilter", "dns"}:
            return "context", "fortigate_utm_context"

        return "context", "fortigate_context"

    if source == "network_monitor":
        note = str((extensions.get("zeek") or {}).get("note") or "")
        if note.startswith("CaptureLoss::"):
            return "health", "zeek_capture_loss"
        return "context", "zeek_notice_context"

    # Unknown canonical sources are not dropped; keep them aside for review.
    if int(wazuh.get("level") or 0) >= 7:
        return "candidate", "wazuh_high_level_fallback"

    return "review", "unclassified_source"


def main():
    parser = argparse.ArgumentParser(description="Audit PEGASO pre-n8n routing gate v1")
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
            if key not in examples:
                examples[key] = []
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
                })

    total = sum(routes.values())

    print("PEGASO PRE-N8N GATE AUDIT")
    print("==========================")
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
