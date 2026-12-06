#!/usr/bin/env python3
import argparse
import json
from collections import Counter, defaultdict

from pegaso_normalizer import classify, normalize_event

def main():
    parser = argparse.ArgumentParser(description="Audit PEGASO normalization coverage")
    parser.add_argument("--input", default="/var/ossec/logs/alerts/alerts.json")
    parser.add_argument("--examples", type=int, default=5)
    args = parser.parse_args()

    partial_missing = Counter()
    partial_by_source = Counter()
    partial_examples = defaultdict(list)

    unrecognized_rule = Counter()
    unrecognized_location = Counter()
    unrecognized_groups = Counter()
    unrecognized_examples = []

    total = 0
    recognized = 0
    ok = 0
    partial = 0
    unrecognized = 0

    with open(args.input, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            total += 1
            family, site = classify(event)

            if family is None:
                unrecognized += 1
                rule = event.get("rule") or {}
                groups = tuple(rule.get("groups") or [])
                location = str(event.get("location") or "")
                rid = str(rule.get("id") or "NONE")
                unrecognized_rule[rid] += 1
                unrecognized_location[location] += 1
                unrecognized_groups[groups] += 1

                if len(unrecognized_examples) < args.examples:
                    unrecognized_examples.append({
                        "rule_id": rid,
                        "groups": list(groups),
                        "location": location,
                        "agent": (event.get("agent") or {}).get("name"),
                        "description": rule.get("description"),
                        "data_keys": sorted((event.get("data") or {}).keys()),
                    })
                continue

            recognized += 1
            n = normalize_event(event)

            if n["normalization"]["status"] == "ok":
                ok += 1
                continue

            partial += 1
            partial_by_source[family] += 1
            missing = tuple(n["normalization"]["missing"])
            partial_missing[missing] += 1

            key = f"{family}:{','.join(missing)}"
            if len(partial_examples[key]) < args.examples:
                partial_examples[key].append({
                    "source": family,
                    "site": site,
                    "missing": list(missing),
                    "rule_id": (event.get("rule") or {}).get("id"),
                    "description": (event.get("rule") or {}).get("description"),
                    "location": event.get("location"),
                    "data": event.get("data") or {},
                })

    print("PEGASO NORMALIZATION AUDIT")
    print("==========================")
    print(f"total:        {total}")
    print(f"recognized:   {recognized}")
    print(f"ok:           {ok}")
    print(f"partial:      {partial}")
    print(f"unrecognized: {unrecognized}")

    print("\nPARTIAL BY SOURCE")
    for k, v in partial_by_source.most_common():
        print(f"{k}: {v}")

    print("\nPARTIAL MISSING PATTERNS")
    for k, v in partial_missing.most_common():
        print(f"{v:5}  {list(k)}")

    print("\nUNRECOGNIZED BY RULE")
    for k, v in unrecognized_rule.most_common(20):
        print(f"{v:5}  rule.id={k}")

    print("\nUNRECOGNIZED BY LOCATION")
    for k, v in unrecognized_location.most_common(20):
        print(f"{v:5}  {k}")

    print("\nUNRECOGNIZED EXAMPLES")
    for e in unrecognized_examples:
        print(json.dumps(e, ensure_ascii=False, indent=2))

    print("\nPARTIAL EXAMPLES")
    for key, examples in partial_examples.items():
        print(f"--- {key} ---")
        for e in examples:
            print(json.dumps(e, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
