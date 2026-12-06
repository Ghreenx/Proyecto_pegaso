# Copia de `/opt/ndr` en sensor (SENSOR) — 2026-10-15

Scripts que existen en el sensor fuera de `/opt/pegaso` y que no estaban en Git. Se copiaron sin cambios: su sha256 coincide con el inventario de `../inventario_opt_ndr.md`.

**No son el código operativo.** El pipeline que corre cada 5 minutos (`pegaso-ndr.timer`) usa `build_features.py`, `score_iforest.py` y `build_behavioral_evidence.py`, idénticos a los de `ndr/` en la raíz del repositorio.

| Grupo | Archivos | Origen |
|---|---|---|
| Prototipo local del 2‑oct (sustituido por Wazuh + n8n) | `abuseipdb_check.py`, `attach_threat_intel.py`, `build_incidents.py`, `build_passive_inventory.py`, `build_ti_candidates.py`, `classify_evidence.py`, `correlate_local.py`, `deduplicate_ti_candidates.py`, `enrich_assets.py`, `enrich_threat_intel.py` | Correlación, inventario pasivo y TI sobre JSONL locales |
| Experimentos Behavior del 12–13‑oct | `build_features_v01_replay.py`, `build_features_v02_candidate.py`, `build_features_v02_replay.py`, `build_features_endtime_candidate.py`, `build_features_endtime_live.py`, `build_features_temporal_validation.py`, `collect_behavior_v02_holdout.py` | Variantes de features y validación temporal |
| Unidades systemd | `systemd/pegaso-behavior-v02-holdout.service`, `.timer` | Instaladas en `/etc/systemd/system`; timer **deshabilitado** |
| Modelo candidato v0.2 | `models/behavior_structural_v02_candidate/metadata.json` | 12 features, 500 árboles; `candidate_not_deployed`. El binario no se versiona |

Los scripts leen `ABUSEIPDB_API_KEY` del entorno: no hay claves en el código. Los datos que generan (`*.jsonl`, `*.csv`, cachés) se quedan en el sensor.
