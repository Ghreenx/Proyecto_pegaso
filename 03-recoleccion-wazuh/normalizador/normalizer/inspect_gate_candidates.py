#!/usr/bin/env python3
import argparse
import json

from pegaso_normalizer import classify, normalize_event
from audit_gate_v2 import route_event

def compact_candidate(raw, norm, reason):
    family, site = classify(raw)
    data = raw.get("data") or {}
    out = {
        "reason": reason,
        "family": family,
        "site": site,
        "event_id": (norm.get("event") or {}).get("id"),
        "event_time": (norm.get("event") or {}).get("time"),
        "event_class": (norm.get("event") or {}).get("class"),
        "src": norm.get("src"),
        "dst": norm.get("dst"),
        "network": norm.get("network"),
        "detection": norm.get("detection"),
        "wazuh": norm.get("wazuh"),
    }

    if family == "suricata":
        out["suricata_raw_relevant"] = {
            "event_type": data.get("event_type"),
            "flow_id": data.get("flow_id"),
            "app_proto": data.get("app_proto"),
            "proto": data.get("proto"),
            "direction": data.get("direction"),
            "alert": data.get("alert"),
            "dns": data.get("dns"),
            "http": data.get("http"),
            "tls": data.get("tls"),
        }

    elif family == "fortigate":
        keys = [
            "devid", "devname", "type", "subtype", "eventtype",
            "action", "level", "srcip", "srcport", "dstip", "dstport",
            "srcintf", "srcintfrole", "dstintf", "dstintfrole",
            "policyid", "sessionid", "service", "app", "appcat",
            "crscore", "crlevel", "craction", "msg",
            "sentbyte", "rcvdbyte", "duration", "trandisp",
            "transip", "transport"
        ]
        out["fortigate_raw_relevant"] = {
            k: data.get(k) for k in keys if k in data
        }

    return out

def main():
    parser = argparse.ArgumentParser(description="Inspect PEGASO gate v2 candidates from raw Wazuh alerts")
    parser.add_argument("--input", default="/var/ossec/logs/alerts/alerts.json")
    args = parser.parse_args()

    candidates = []

    with open(args.input, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue

            family, _ = classify(raw)
            if family is None:
                continue

            norm = normalize_event(raw)
            route, reason = route_event(norm)
            if route == "candidate":
                candidates.append(compact_candidate(raw, norm, reason))

    print("PEGASO GATE V2 - CANDIDATE INSPECTION")
    print("=====================================")
    print(f"candidates: {len(candidates)}")
    for idx, item in enumerate(candidates, 1):
        print(f"\n--- CANDIDATE {idx} ---")
        print(json.dumps(item, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
