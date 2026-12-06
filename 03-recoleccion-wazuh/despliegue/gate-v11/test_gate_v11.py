#!/usr/bin/env python3
"""
Prueba sintética del gate y el normalizador v1.1 frente a los instalados (sin red ni archivos de Wazuh).
Uso: python3 test_gate_v11.py <carpeta con los instalados> <carpeta con los nuevos>
     (cada carpeta contiene pegaso_normalizer.py y pegaso_gate.py)
Solo deben cambiar:
  * FortiGate UTM virus/infected -> candidate "fortigate_av_detection_candidate" (antes contexto si estaba bloqueado);
  * FortiGate eventtype ftgd_err -> health "fortigate_rating_error_health" (antes contexto);
  * el normalizador guarda virus, dtype, ref, filename y quarskip, y añade el nombre del virus a la firma.
Todo lo demás debe salir idéntico.
"""
import copy
import importlib.util
import json
import sys

FAILS = []


def check(cond, msg):
    print(("OK    " if cond else "FALLO ") + msg)
    if not cond:
        FAILS.append(msg)


def load(folder, tag):
    mods = {}
    for name in ("pegaso_normalizer", "pegaso_gate"):
        spec = importlib.util.spec_from_file_location(f"{name}_{tag}", f"{folder}/{name}.py")
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        mods[name] = m
    return mods


OLD, NEW = load(sys.argv[1], "instalado"), load(sys.argv[2], "nuevo")


def run(mods, alert):
    n = mods["pegaso_normalizer"].normalize_event(copy.deepcopy(alert))
    return n, mods["pegaso_gate"].route_event(n)


def fg(**data):
    base = {"devname": "FortiGate-40F", "srcip": "RED-INT-C.23", "srcport": "50111", "dstip": "100.63.212.42", "dstport": "8080",
            "proto": "6", "eventtime": "1760548640123456789", "srcintfrole": "lan", "dstintfrole": "wan", "level": "warning"}
    base.update(data)
    return {"id": "1760548640.1", "timestamp": "2026-10-15T17:17:20.362+0000", "rule": {"id": "81639", "level": 6, "groups": ["fortigate"]},
            "agent": {"id": "000", "name": "wazuh"}, "manager": {"name": "wazuh"}, "location": "RED-INT-C.1", "data": base}


AV = dict(type="utm", subtype="virus", eventtype="infected", msg="File is infected.", virus="MSIL/Kryptik.AMRB!tr", dtype="av-engine",
          ref="http://www.fortinet.com/ve?vn=MSIL%2FKryptik.AMRB%21tr", filename="factura.exe", quarskip="No-skip",
          crlevel="critical", crscore="50", craction="2", direction="incoming", service="HTTP")
cases = {
    "av_bloqueado": fg(action="blocked", **AV),
    "av_no_bloqueado": fg(action="passthrough", **AV),
    "av_sin_nombre": fg(action="blocked", **{k: v for k, v in AV.items() if k != "virus"}),
    "rating_error": fg(type="utm", subtype="webfilter", eventtype="ftgd_err", action="blocked", msg="A rating error occurs", level="error",
                       hostname="ejemplo.invalid", url="/", profile="default"),
    "app_ctrl": fg(type="utm", subtype="app-ctrl", eventtype="signature", action="pass", msg="Web.Client: HTTPS.BROWSER", app="HTTPS.BROWSER",
                   appcat="Web.Client", apprisk="medium", level="information"),
    "virus_otro_eventtype": fg(type="utm", subtype="virus", eventtype="oversize", action="blocked", msg="File reaches over size limit."),
    "trafico_deny": fg(type="traffic", subtype="forward", action="deny", msg=None),
    "trafico_riesgo_permitido": fg(type="traffic", subtype="forward", action="accept", crscore="50", crlevel="high"),
    "trafico_normal": fg(type="traffic", subtype="forward", action="accept"),
    "suricata": {"id": "1760548641.2", "timestamp": "2026-10-15T17:17:21+0000", "rule": {"id": "86601", "level": 3, "groups": ["ids", "suricata"]},
                 "agent": {"id": "001", "name": "sensor-p5"}, "location": "/var/log/suricata/eve.json",
                 "data": {"timestamp": "2026-10-15T17:17:21.000+0000", "src_ip": "RED-INT-C.23", "src_port": "50112", "dest_ip": "1.0.0.9",
                          "dest_port": "443", "proto": "TCP", "event_type": "alert",
                          "alert": {"signature": "ET MALWARE Prueba", "category": "A Network Trojan was detected", "severity": "1",
                                    "signature_id": "2000001", "metadata": {"signature_severity": ["Major"], "confidence": ["High"]}}}},
    "zeek": {"id": "1760548642.3", "timestamp": "2026-10-15T17:17:22+0000", "rule": {"id": "100100", "level": 3, "groups": ["zeek"]},
             "agent": {"id": "001", "name": "sensor-p5"}, "location": "/opt/zeek/logs/current/notice.log",
             "data": {"ts": "1760548642.0", "note": "Scan::Port_Scan", "msg": "prueba", "src": "RED-INT-C.23"}},
    "behavior": {"id": "1760548643.4", "timestamp": "2026-10-15T17:17:23+0000", "rule": {"id": "100200", "level": 7, "groups": ["pegaso"]},
                 "agent": {"id": "000", "name": "wazuh"}, "location": "pegaso",
                 "data": {"evidence_type": "behavioral_anomaly", "evidence_id": "beh-1", "window_start": "2026-10-15T17:00:00Z",
                          "site": "p5", "src_ip": "RED-INT-C.23", "anomaly_score": "0.71", "model": "iforest-v1"}},
}

results = {k: (run(OLD, a), run(NEW, a)) for k, a in cases.items()}
for k, ((no, ro), (nn, rn)) in results.items():
    print(f"      {k}: instalado={ro}  nuevo={rn}")

(_, ro), (nn, rn) = results["av_bloqueado"]
check(ro == ("context", "fortigate_high_risk_blocked_context") and rn == ("candidate", "fortigate_av_detection_candidate"),
      "antivirus bloqueado: de contexto a evidencia base (candidate)")
check(nn["extensions"]["fortigate"].get("virus") == "MSIL/Kryptik.AMRB!tr" and nn["extensions"]["fortigate"].get("dtype") == "av-engine"
      and nn["extensions"]["fortigate"].get("filename") == "factura.exe" and "ref" in nn["extensions"]["fortigate"]
      and nn["extensions"]["fortigate"].get("quarskip") == "No-skip", "antivirus: se guardan virus, dtype, ref, filename y quarskip")
check(nn["detection"]["signature"] == "File is infected. (MSIL/Kryptik.AMRB!tr)", "antivirus: el nombre del virus va en la firma")
(no, ro), (nn, rn) = results["av_no_bloqueado"]
check(rn == ("candidate", "fortigate_av_detection_candidate") and ro[0] == "candidate", "antivirus no bloqueado: evidencia base (ya lo era, con otro motivo)")
(no, ro), (nn, rn) = results["av_sin_nombre"]
check(rn[0] == "candidate" and nn["detection"]["signature"] == "File is infected.", "antivirus sin nombre de virus: firma sin cambios")
(no, ro), (nn, rn) = results["rating_error"]
check(ro == ("context", "fortigate_rating_error_context") and rn == ("health", "fortigate_rating_error_health"),
      "error de clasificación de FortiGuard: de contexto a salud del sensor")
check(results["virus_otro_eventtype"][0][1] == results["virus_otro_eventtype"][1][1] == ("context", "fortigate_blocked_context"),
      "otro evento del antivirus (oversize): sin cambios")


def strip_av(n):
    m = copy.deepcopy(n)
    for k in ("virus", "dtype", "ref", "filename", "quarskip"):
        m.get("extensions", {}).get("fortigate", {}).pop(k, None)
    return m


same = [k for k in cases if not k.startswith("av_") and k != "rating_error"]
check(all(results[k][0][1] == results[k][1][1] for k in same), "ruta idéntica en el resto: " + ", ".join(same))
check(all(json.dumps(results[k][0][0], sort_keys=True) == json.dumps(results[k][1][0], sort_keys=True) for k in same + ["rating_error"]),
      "normalización idéntica en todo lo que no es antivirus")
(no, _), (nn, _) = results["av_bloqueado"]
a, b = strip_av(no), strip_av(nn)
a["detection"]["signature"] = b["detection"]["signature"] = None
check(json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True), "antivirus: aparte de los 5 campos y la firma, nada más cambia")
check(OLD["pegaso_gate"].GATE_VERSION == "1.0" and NEW["pegaso_gate"].GATE_VERSION == "1.1", "versión del gate: 1.0 -> 1.1")
check(NEW["pegaso_normalizer"].SCHEMA_VERSION == OLD["pegaso_normalizer"].SCHEMA_VERSION, "el esquema del evento normalizado no cambia")

print()
print("RESULTADO: " + ("TODO OK" if not FAILS else f"{len(FAILS)} FALLO(S)"))
sys.exit(1 if FAILS else 0)
