# Gate y normalizador v1.1 en Wazuh (prioridad v1.1)

Diseño y decisiones: `docs/fase3/utm-v1.1-diagnostico-y-diseno.md` (aprobado por Leonardo el 2026-10-16). Se instala **después** de aplicar la migración 012 (`deploy/prod/prioridad-v1/aplicar_012.sh`).

| Archivo | Uso |
|---|---|
| `instalar_gate_v11.sh` | Comprobaciones, prueba sintética, prueba con datos reales (solo lectura), respaldo, `APLICAR`, sustitución de los 2 archivos, **reinicio de `pegaso-pipeline`**, revisión de 60 s con restauración automática si falla y comprobación en vivo |
| `revertir_gate_v11.sh` | Vuelve a la versión anterior desde el respaldo y reinicia `pegaso-pipeline` |
| `nuevo/pegaso_gate.py`, `nuevo/pegaso_normalizer.py` | Versión nueva (sha256 `b8f5c202…` y `8df1b11a…`); en el kit se copian desde `wazuh/normalizer/` |
| `test_gate_v11.py` | Prueba sintética: instalados frente a nuevos |
| `probar_en_wazuh.py` | Prueba con los últimos 50 MB reales de `alerts.json`, sin enviar nada |

Qué cambia:

- **Gate 1.0 → 1.1:**
  - el antivirus de FortiGate (UTM `virus`, `eventtype=infected`) pasa a `candidate` (evidencia base), con cualquier acción;
  - los errores de clasificación de FortiGuard (`ftgd_err`) pasan a `health` (salud del sensor), en lugar de a contexto.
- **Normalizador:**
  - guarda `virus`, `dtype`, `ref`, `filename` y `quarskip` en `extensions.fortigate`;
  - añade el nombre del virus a la firma: "File is infected. (MSIL/Kryptik.AMRB!tr)".
- Todo lo demás sale idéntico, y la prueba con datos reales lo comprueba antes de pedir `APLICAR`.

La instalación reinicia `pegaso-pipeline` unos segundos. El servicio retoma `alerts.json` donde iba, y la base del *dispatcher* evita reenviar lo ya enviado.

Simulación local (`deploy/test/gate-v11/simular_gate_v11.sh`, 7 casos):
- instalar, repetir y revertir;
- error tras el reinicio, con restauración automática;
- archivos instalados distintos de Git, sin tocar nada;
- cancelar;
- fallo de arranque;
- sin datos en vivo.
