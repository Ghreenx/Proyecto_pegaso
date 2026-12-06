# PEGASO TI Feed Manager

Normaliza inteligencia de amenazas de varias fuentes antes de incorporarla
a la tabla `threat_intelligence`.

## Fuentes iniciales

- ThreatFox: IOC recientes mediante API.
- URLhaus: feed `recent.json`.

La misma variable `ABUSECH_AUTH_KEY` se utiliza para ambas fuentes.

## Principios

- El valor del proveedor se preserva; no se convierte automáticamente en el
  riesgo final de PEGASO.
- `provider_score` conserva la semántica del proveedor.
- ThreatFox `confidence_level` se almacena como `provider_score`.
- URLhaus no recibe un score inventado.
- URL e indicadores derivados de host se guardan por separado.
- Los indicadores derivados de una URL conservan el puerto, path y URL de
  origen en `metadata`.
- Los registros se refrescan mediante UPSERT.
- La vigencia inicial es 48 h para ThreatFox y 24 h para URLhaus; esta es una
  política de caché de PEGASO, no una afirmación de permanencia del IOC.

## Prueba sin modificar PostgreSQL

```bash
python3 /opt/pegaso/n8n/ti/pegaso_ti_feed_manager.py --dry-run
```

## Importación

```bash
python3 /opt/pegaso/n8n/ti/pegaso_ti_feed_manager.py
```

El script lee `ABUSECH_AUTH_KEY` desde `/opt/pegaso-n8n/.env`.

Para la base de datos propia de PEGASO utiliza:

- `PEGASO_POSTGRES_USER` (por defecto: `pegaso_app`)
- `PEGASO_POSTGRES_DB` (por defecto: `pegaso`)

Estas variables se mantienen separadas de `POSTGRES_USER` y `POSTGRES_DB`,
que pertenecen a la base utilizada por n8n.
