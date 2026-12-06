# Inventario de /opt/ndr en sensor — 2026-10-15

Capturado con comandos de solo lectura (sha256sum). `/opt/pegaso` en sensor está en el commit `7f79e17`, con el árbol limpio.

| Archivo | sha256 (12) | ¿En Git? |
|---|---|---|
| `/opt/ndr/abuseipdb_check.py` | `ee23aadcf08e` | **no** |
| `/opt/ndr/attach_threat_intel.py` | `76694ca04bab` | **no** |
| `/opt/ndr/build_behavioral_evidence.py` | `d750c450d1c2` | sí (idéntico) |
| `/opt/ndr/build_features.py` | `9b8afd28212b` | sí (idéntico) |
| `/opt/ndr/build_features_endtime_candidate.py` | `c2ad70087481` | **no** |
| `/opt/ndr/build_features_endtime_live.py` | `0b30e59f76b0` | **no** |
| `/opt/ndr/build_features_temporal_validation.py` | `2ebe6a8ad5ce` | **no** |
| `/opt/ndr/build_features_v01_replay.py` | `5ef432004468` | **no** |
| `/opt/ndr/build_features_v02_candidate.py` | `5b7ef30dfc03` | **no** |
| `/opt/ndr/build_features_v02_replay.py` | `46e318d4d92a` | **no** |
| `/opt/ndr/build_incidents.py` | `d105d183a1cb` | **no** |
| `/opt/ndr/build_passive_inventory.py` | `78e3cc96c347` | **no** |
| `/opt/ndr/build_ti_candidates.py` | `f25d52d776d6` | **no** |
| `/opt/ndr/classify_evidence.py` | `474443054674` | **no** |
| `/opt/ndr/collect_behavior_v02_holdout.py` | `d66b567c1329` | **no** |
| `/opt/ndr/correlate_local.py` | `e9307105ec6e` | **no** |
| `/opt/ndr/deduplicate_ti_candidates.py` | `9845a93f8710` | **no** |
| `/opt/ndr/enrich_assets.py` | `ea4c3ef4eee4` | **no** |
| `/opt/ndr/enrich_threat_intel.py` | `10b7e243fde4` | **no** |
| `/opt/ndr/isolation_forest_p5.joblib` | `73c4b3d5abb0` | binario, no se versiona |
| `/opt/ndr/score_iforest.py` | `a45dd6734577` | sí (idéntico) |
| `/opt/ndr/train_iforest.py` | `1510a03ec6f0` | sí (idéntico) |

Unidades systemd: `pegaso-ndr.timer` (activo, cada 5 min) y `pegaso-behavior-v02-holdout.timer` (deshabilitado; ejecuta `/opt/ndr/collect_behavior_v02_holdout.py`, que no está en Git).

Copias de seguridad presentes en el sensor: `/opt/ndr-backup-20261002-215828`, `/opt/ndr-backup-20261012-122817`, `/opt/ndr-backup-before-longflow-fix-20261013`, `/opt/pegaso-behavior-endtime-v03`.

`evidence_behavioral.jsonl`: 7755 líneas (append-only, sin rotación).
