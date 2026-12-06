#!/usr/bin/env python3
import argparse
import json
from collections import Counter

from pegaso_normalizer import classify, normalize_event


def top(counter, n=20):
    for key, count in counter.most_common(n):
        print(f"{count:8}  {key}")


def main():
    parser = argparse.ArgumentParser(
        description="Measure PEGASO event volume before defining the Wazuh -> n8n selection gate"
    )
    parser.add_argument("--input", default="/var/ossec/logs/alerts/alerts.json")
    parser.add_argument("--top", type=int, default=20)
    args = parser.parse_args()

    total = 0
    recognized = 0

    by_source = Counter()
    by_class = Counter()
    by_wazuh_level = Counter()

    suri_category = Counter()
    suri_signature = Counter()
    suri_severity = Counter()
    suri_action = Counter()

    forti_type = Counter()
    forti_subtype = Counter()
    forti_action = Counter()
    forti_level = Counter()
    forti_devname = Counter()

    zeek_note = Counter()
    zeek_class = Counter()

    behavioral_model = Counter()

    with open(args.input, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue

            total += 1
            family, _ = classify(raw)
            if family is None:
                continue

            event = normalize_event(raw)
            recognized += 1

            by_source[family] += 1
            by_class[event["event"]["class"]] += 1
            by_wazuh_level[str(event["wazuh"]["level"])] += 1

            ext = event.get("extensions") or {}

            if family == "suricata":
                s = ext.get("suricata") or {}
                suri_category[str(event["detection"].get("category"))] += 1
                suri_signature[str(event["detection"].get("signature"))] += 1
                suri_severity[str(event["detection"].get("source_severity"))] += 1
                suri_action[str(event["event"].get("action"))] += 1

            elif family == "fortigate":
                fg = ext.get("fortigate") or {}
                forti_type[str(fg.get("type"))] += 1
                forti_subtype[str(fg.get("subtype"))] += 1
                forti_action[str(event["event"].get("action"))] += 1
                forti_level[str(event["detection"].get("source_severity"))] += 1
                forti_devname[str(fg.get("devname"))] += 1

            elif family == "zeek":
                z = ext.get("zeek") or {}
                zeek_note[str(z.get("note"))] += 1
                zeek_class[str(event["event"].get("class"))] += 1

            elif family == "behavioral":
                b = ext.get("behavioral") or {}
                behavioral_model[str(b.get("model"))] += 1

    print("PEGASO PRE-N8N VOLUME AUDIT")
    print("===========================")
    print(f"total input:  {total}")
    print(f"recognized:   {recognized}")

    print("\nBY SOURCE")
    top(by_source, args.top)

    print("\nBY EVENT CLASS")
    top(by_class, args.top)

    print("\nBY WAZUH LEVEL")
    top(by_wazuh_level, args.top)

    print("\nSURICATA - CATEGORY")
    top(suri_category, args.top)

    print("\nSURICATA - SIGNATURE")
    top(suri_signature, args.top)

    print("\nSURICATA - SOURCE SEVERITY")
    top(suri_severity, args.top)

    print("\nSURICATA - ACTION")
    top(suri_action, args.top)

    print("\nFORTIGATE - DEVICE")
    top(forti_devname, args.top)

    print("\nFORTIGATE - TYPE")
    top(forti_type, args.top)

    print("\nFORTIGATE - SUBTYPE")
    top(forti_subtype, args.top)

    print("\nFORTIGATE - ACTION")
    top(forti_action, args.top)

    print("\nFORTIGATE - SOURCE LEVEL")
    top(forti_level, args.top)

    print("\nZEEK - EVENT CLASS")
    top(zeek_class, args.top)

    print("\nZEEK - NOTE")
    top(zeek_note, args.top)

    print("\nBEHAVIORAL - MODEL")
    top(behavioral_model, args.top)


if __name__ == "__main__":
    main()
