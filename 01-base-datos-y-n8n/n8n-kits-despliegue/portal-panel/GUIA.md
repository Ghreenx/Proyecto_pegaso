# Kit: vistas del tablero de inicio (migración 022)

Añade las vistas de resumen que usa la **pestaña de inicio (tablero)** del portal: eventos por día, inteligencia de amenazas y anomalías. El resto del tablero (prioridad, casos, IA, pendientes, episodios por día) sale de vistas que ya existen (`portal.episodios`, `portal.evaluaciones_ia`).

**No toca el motor.** 022 solo **añade tres vistas** de solo lectura (`portal.panel_eventos_dia`, `portal.panel_ti`, `portal.panel_anomalias`). No cambia tablas, datos, n8n ni reglas. Requiere la 021.

## Qué incluye

| Archivo | Para qué |
|---|---|
| `022_portal_panel.sql` | Crea las tres vistas de resumen del tablero |
| `022_rollback.sql` | Quita las tres vistas |
| `checks_022.sql` | Comprobaciones de solo lectura (se deshacen) |
| `aplicar_022.sh` | Comprobaciones, respaldo, ensayo, `APLICAR` y verificación |

## Cómo se aplica

1. **Base de datos** (servidor n8n, como root):

```bash
bash aplicar_022.sh
```

Debe terminar en `022 APLICADA Y VERIFICADA`. Para revertir: `bash aplicar_022.sh revertir`.

2. **Portal:** vuelve a armar e instalar el portal con el kit de siempre (`deploy/portal/armar_kits.py` → `pegaso-kit-portal-servidor.tgz` → `instalar_portal.sh`). Trae la pestaña **Inicio** con el tablero.

## Cómo comprobarlo

Entra al portal: la página de inicio muestra las tarjetas (episodios por prioridad, estado de casos, revisión de la IA, pendientes, episodios y eventos por día, inteligencia de amenazas y anomalías), cada una enlazada a su lista o al explorador ya filtrado.
