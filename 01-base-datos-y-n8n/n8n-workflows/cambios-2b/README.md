# Cambios de workflows — Fase 2b (wf-2b-v1)

Cuatro nodos SQL que crean vínculos evento → episodio. `actual/` contiene el SQL publicado al 2026-10-15; `nuevo/` contiene la versión propuesta.

| Workflow | Nodo | Cambio |
|---|---|---|
| Ingest Candidate `dm0Q6oqZT2sBudJ7` | Create or Update Incident | Lee la ventana de episodio de `episode_policy` (la de `status = 'active'`). Con **legacy-v0** (activa hoy) agrupa igual que antes. Con **v1**, al superar 24 h abre un episodio nuevo y registra `continuation`. Guarda el vínculo clasificado (`seed` / `same_correlation_key`) |
| Ingest Candidate | Correlate Existing Context | Guarda el vínculo clasificado: `flow_exact` → `technical_correlation` / `support`; DNS → `dns_same_domain` / `temporal_coincidence` / `context`. `match_details` registra el desfase en segundos y el evento candidato |
| Ingest Candidate | Correlate Incoming Context | Igual que el anterior |
| Ingest Context `M9x5p4Ir1fpsip5c` | Correlate Context | Igual que el anterior, con su propio método y autor |

Lo que **no** cambia:
- `relation_type` y `relation_reason`, así que las vistas de prioridad v01 dan los mismos resultados;
- el CTE `candidate`;
- las columnas de salida que usan los nodos siguientes (solo se añaden tres informativas).

## Activación en dos pasos

1. **Publicar los nodos nuevos** con `legacy-v0` activa: los episodios no cambian; solo empiezan a guardarse las etiquetas.
2. **Activar la regla v1** con un cambio de una fila en `episode_policy` (`legacy-v0` → `retired`, `v1` → `active`). Se revierte al instante con el cambio inverso, sin tocar n8n.

## Validación

`deploy/test/wf2b/run_wf2b_on_copy.sh` ejecuta en una copia aislada, como `pegaso_app`:
- una **regresión**: el mismo escenario con el SQL publicado y con el nuevo, que bajo `legacy-v0` deben dar episodios y vínculos idénticos;
- **pruebas funcionales**: clasificación, regla v1 con continuación, inactividad, corroboración por flujo y por DNS, y reenvíos.
