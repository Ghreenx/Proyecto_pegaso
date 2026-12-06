#!/usr/bin/env python3
"""
Prueba con datos reales del gate y el normalizador v1.1 frente a los instalados. SOLO LECTURA: lee los
últimos N MB de /var/ossec/logs/alerts/alerts.json (lo que lee pegaso-pipeline) y no envía nada.
Uso: python3 probar_en_wazuh.py <carpeta instalados> <carpeta nuevos> <MB> [alerts.json]
Cuenta los cambios de ruta (instalado -> nuevo) y las diferencias de normalización. Solo deben cambiar el
antivirus (a evidencia base) y los errores de FortiGuard (a salud del sensor).
"""
import collections
import copy
import importlib.util
import json
import os
import sys


def load(folder, tag):
    mods = {}
    for name in ("pegaso_normalizer", "pegaso_gate"):
        spec = importlib.util.spec_from_file_location(f"{name}_{tag}", os.path.join(folder, name + ".py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        mods[name] = m
    return mods


def main():
    old, new = load(sys.argv[1], "instalado"), load(sys.argv[2], "nuevo")
    mb = int(sys.argv[3])
    path = sys.argv[4] if len(sys.argv) > 4 else "/var/ossec/logs/alerts/alerts.json"
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(max(0, size - mb * 1024 * 1024))
        if f.tell() > 0:
            f.readline()                      # primera línea incompleta
        data = f.read()
    routes_old, changes, other_norm, unexpected = collections.Counter(), collections.Counter(), 0, collections.Counter()
    total = bad = skipped = 0
    for line in data.splitlines():
        if not line.strip():
            continue
        try:
            alert = json.loads(line)
        except ValueError:
            bad += 1
            continue
        no = old["pegaso_normalizer"].normalize_event(copy.deepcopy(alert))
        nn = new["pegaso_normalizer"].normalize_event(copy.deepcopy(alert))
        if no is None and nn is None:
            skipped += 1
            continue
        total += 1
        ro, rn = old["pegaso_gate"].route_event(no), new["pegaso_gate"].route_event(nn)
        routes_old[ro[0]] += 1
        fgx = ((nn or {}).get("extensions") or {}).get("fortigate") or {}
        is_av = fgx.get("subtype") == "virus"
        if ro != rn:
            key = f"{ro[0]}:{ro[1]} -> {rn[0]}:{rn[1]}"
            changes[key] += 1
            expected = (rn == ("candidate", "fortigate_av_detection_candidate") and is_av) or \
                       (rn == ("health", "fortigate_rating_error_health") and ro == ("context", "fortigate_rating_error_context"))
            if not expected:
                unexpected[key] += 1
        if not is_av and json.dumps(no, sort_keys=True) != json.dumps(nn, sort_keys=True):
            other_norm += 1
    print(f"alertas leídas: {total} (últimos {mb} MB de {path}; no PEGASO: {skipped}; líneas ilegibles: {bad})")
    print("rutas con el gate instalado: " + ", ".join(f"{k}={v}" for k, v in sorted(routes_old.items())))
    if changes:
        for k, v in changes.most_common():
            print(f"cambio: {k}: {v}")
    else:
        print("cambio: ninguno")
    print(f"normalización distinta fuera del antivirus: {other_norm}")
    print(f"cambios no previstos: {sum(unexpected.values())}" + ("" if not unexpected else " -> " + "; ".join(f"{k}: {v}" for k, v in unexpected.items())))
    ok = not unexpected and other_norm == 0 and total > 0
    print("RESULTADO DATOS REALES: " + ("OK" if ok else "REVISAR"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
