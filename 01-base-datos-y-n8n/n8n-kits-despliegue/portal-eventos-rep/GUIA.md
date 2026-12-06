# Kit: reputación de AbuseIPDB en el explorador (migración 021)

Hace que el explorador «Descubrir eventos» pueda **mostrar y filtrar la reputación de AbuseIPDB** (hoy solo se ve en la ficha del evento). Con esto, en la lista aparece el tramo (`reportes aislados` / `reportada por abuso` / `mala reputación`) y se puede buscar, por ejemplo, `reputacion:mala` o `reputacion:>=25`.

**No toca el motor.** 021 solo **amplía la vista** `portal.eventos` con una columna calculada (`reputacion_abuseipdb`). No cambia tablas, datos, n8n ni reglas. Requiere la 020. Como `portal.episodio_evidencia` depende de `portal.eventos`, la reversión recrea ambas vistas con su definición de 013.

## Qué incluye

| Archivo | Para qué |
|---|---|
| `021_portal_eventos_rep.sql` | Añade la columna `reputacion_abuseipdb` a `portal.eventos` |
| `021_rollback.sql` | Vuelve `portal.eventos` (y `portal.episodio_evidencia`) a su definición de 013 |
| `checks_021.sql` | Comprobaciones de solo lectura (se deshacen) |
| `aplicar_021.sh` | Comprobaciones, respaldo, ensayo, `APLICAR` y verificación |

## Cómo se aplica

1. **Base de datos** (servidor n8n, como root):

```bash
bash aplicar_021.sh
```

Debe terminar en `021 APLICADA Y VERIFICADA`. Para revertir: `bash aplicar_021.sh revertir`.

2. **Portal:** vuelve a armar e instalar el portal con el kit de siempre (`deploy/portal/armar_kits.py` → `pegaso-kit-portal-servidor.tgz` → `instalar_portal.sh` en PORTAL). Trae la §2 (visualización) y la §5 (el explorador ya muestra y filtra la rareza y la reputación).

## Cómo comprobarlo

En el explorador, busca `reputacion:mala` o `anomalia:>=0.6`: la lista muestra el tramo de reputación y la etiqueta de rareza, y la fila desplegable añade esas filas con sus botones +/−.
