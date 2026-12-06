#!/usr/bin/env python3
import argparse
import datetime
import json
import uuid
from collections import Counter

# Historial: 1.0 inicial; 1.1 (2026-10-16) antivirus de FortiGate como evidencia base y ftgd_err a salud;
# 1.2 (2026-11-18) familia host_auth (Componente D); 1.3 (2026-11-19) RETIRO de host_auth (PEGASO trabaja
# solo por monitoreo de red) y reclasificación del reconocimiento (ver correcciones post-ATA);
# 1.4 (2026-11-19) fuerza bruta SSH de Zeek (SSH::Password_Guessing / Login_By_Password_Guesser) como
# ataque de CREDENCIALES -> candidate, para priorizarla P2 directo (regla R2, migración 042).
GATE_VERSION = "1.4"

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

# #4 (post-ATA): el reconocimiento VÁLIDO debe ser evidencia base (candidate), no quedar en contexto.
# Categorías de Suricata asociadas a reconocimiento/escaneo.
RECON_SURICATA_CATEGORIES = {
    "Attempted Information Leak",
    "Detection of a Network Scan",
    "Network Scan",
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

        # #4: reconocimiento VÁLIDO -> candidate. Criterio anti-ruido: solo si es una detección
        # deliberada de recon interno (regla local, metadata scope=internal_recon) o un recon/escaneo
        # con severidad real (Major/Critical). El recon informativo de bajo valor queda en context.
        meta = (extensions.get("suricata") or {}).get("metadata") or {}
        scope_meta = meta.get("scope") or []
        if isinstance(scope_meta, str):
            scope_meta = [scope_meta]
        sev_list = meta.get("signature_severity") or []
        sev0 = sev_list[0] if isinstance(sev_list, list) and sev_list else None
        if category in RECON_SURICATA_CATEGORIES or "internal_recon" in scope_meta:
            if "internal_recon" in scope_meta or sev0 in ("Major", "Critical"):
                return "candidate", "suricata_recon_candidate"
            return "context", "suricata_recon_context"

        return "context", "suricata_context"

    if source == "firewall":
        fg = extensions.get("fortigate") or {}
        fg_type = str(fg.get("type") or "").lower()
        fg_subtype = str(fg.get("subtype") or "").lower()
        eventtype = str(fg.get("eventtype") or "").lower()
        crscore = fg.get("crscore")
        crlevel = str(fg.get("crlevel") or "").lower()

        # v1.1 (aprobado por Leonardo el 2026-10-16, docs/fase3/utm-v1.1-diagnostico-y-diseno.md):
        # la detección del antivirus es evidencia base, esté bloqueada o no; la prioridad lo distingue
        # (V1 bloqueada = P2, V2 no bloqueada = P3).
        if fg_type == "utm" and fg_subtype == "virus" and eventtype == "infected":
            return "candidate", "fortigate_av_detection_candidate"

        # Sin licencia, FortiGuard no puede clasificar las webs: es un fallo del sensor, no actividad.
        if eventtype == "ftgd_err":
            return "health", "fortigate_rating_error_health"

        try:
            crscore_num = int(float(crscore)) if crscore is not None else None
        except (TypeError, ValueError):
            crscore_num = None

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

        if event_class == "network.dns":
            return "context", "zeek_dns_context"

        # #2: avisos de escaneo de las políticas nativas de Zeek (Scan::Port_Scan / Scan::Address_Scan)
        # son reconocimiento -> evidencia base (candidate), no contexto.
        if note.startswith("Scan::"):
            return "candidate", "zeek_scan_candidate"

        # Fuerza bruta de credenciales SSH detectada por la política nativa de Zeek
        # (detect-bruteforcing): SSH::Password_Guessing / SSH::Login_By_Password_Guesser. Es un ataque
        # de CREDENCIALES (T1110), no reconocimiento: evidencia base (candidate), con marca propia para
        # que la prioridad lo ponga en P2 directo (regla R2, migración 042), por encima del recon (R1).
        if note.startswith("SSH::Password_Guessing") or note.startswith("SSH::Login_By_Password_Guesser"):
            return "candidate", "zeek_ssh_bruteforce_candidate"

        return "context", "zeek_notice_context"

    if int(wazuh.get("level") or 0) >= 7:
        return "review", "wazuh_high_level_unclassified"

    return "review", "unclassified_source"


def add_routing(event, route, reason):
    out = dict(event)
    out["routing"] = {
        "gate_version": GATE_VERSION,
        "route": route,
        "reason": reason,
    }
    return out


def open_output(path):
    return open(path, "w", encoding="utf-8") if path else None


def main():
    parser = argparse.ArgumentParser(description="PEGASO operational pre-n8n gate")
    parser.add_argument("--input", required=True, help="Normalized PEGASO JSONL")
    parser.add_argument("--candidates", default="/tmp/pegaso-candidates.jsonl")
    parser.add_argument("--context", default="/tmp/pegaso-context.jsonl")
    parser.add_argument("--health", default="/tmp/pegaso-health.jsonl")
    parser.add_argument("--review", default="/tmp/pegaso-review.jsonl")
    parser.add_argument("--suppressed", default=None,
                        help="Optional output for suppressed events. Default: do not write them.")
    parser.add_argument("--stats-out", default=None,
                        help="Optional TSV to APPEND per-run route/reason counts (for daily volume "
                             "metrics). Default: do not write. Does not change routing.")
    args = parser.parse_args()

    outputs = {
        "candidate": open_output(args.candidates),
        "context": open_output(args.context),
        "health": open_output(args.health),
        "review": open_output(args.review),
        "suppress": open_output(args.suppressed),
    }

    counts = Counter()
    reasons = Counter()

    try:
        with open(args.input, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    counts["invalid_json"] += 1
                    continue

                route, reason = route_event(event)
                counts[route] += 1
                reasons[reason] += 1

                handle = outputs.get(route)
                if handle is not None:
                    routed = add_routing(event, route, reason)
                    handle.write(json.dumps(
                        routed,
                        ensure_ascii=False,
                        separators=(",", ":")
                    ) + "\n")
    finally:
        for handle in outputs.values():
            if handle is not None:
                handle.close()

    print("PEGASO OPERATIONAL GATE")
    print("=======================")
    for route in ("candidate", "context", "health", "review", "suppress"):
        print(f"{route}: {counts[route]}")
    if counts["invalid_json"]:
        print(f"invalid_json: {counts['invalid_json']}")

    print("\nOUTPUTS")
    print(f"candidate: {args.candidates}")
    print(f"context:   {args.context}")
    print(f"health:    {args.health}")
    print(f"review:    {args.review}")
    print(f"suppress:  {args.suppressed or 'not written'}")

    # Conteos persistibles (opcional): una fila TSV por ruta y por motivo, con un uid de corrida.
    # Alimenta las métricas diarias de volumen (migración 027). No cambia el enrutado.
    if args.stats_out:
        run_uid = uuid.uuid4()
        run_ts = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        with open(args.stats_out, "a", encoding="utf-8") as sf:
            for route in ("candidate", "context", "health", "review", "suppress"):
                sf.write(f"{run_uid}\t{run_ts}\t{GATE_VERSION}\troute\t{route}\t{counts[route]}\n")
            sf.write(f"{run_uid}\t{run_ts}\t{GATE_VERSION}\tmeta\tinvalid_json\t{counts['invalid_json']}\n")
            for reason, n in sorted(reasons.items()):
                sf.write(f"{run_uid}\t{run_ts}\t{GATE_VERSION}\treason\t{reason}\t{n}\n")


if __name__ == "__main__":
    main()
