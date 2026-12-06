# Kit: pantalla de Activos del portal (migración 023)

Añade la vista de solo lectura `portal.activos` para la nueva pestaña **Activos** del portal: el inventario de activos (`asset_inventory`) con IP, nombre/host, tipo, servicio, **criticidad**, estado, origen y, por cada IP, el nº de episodios y el último visto.

**No toca el motor.** 023 solo **añade una vista** (`portal.activos`). No cambia tablas, datos, n8n ni reglas. Requiere la 022. La cuenta `pegaso_portal` sigue sin poder leer `asset_inventory` directamente; solo lee la vista.

## Qué incluye

| Archivo | Para qué |
|---|---|
| `023_portal_activos.sql` | Crea la vista `portal.activos` |
| `023_rollback.sql` | Quita la vista |
| `checks_023.sql` | Comprobaciones de solo lectura (se deshacen) |
| `aplicar_023.sh` | Comprobaciones, respaldo, ensayo, `APLICAR` y verificación |

## Cómo se aplica

1. **Base de datos** (servidor n8n, como root):

```bash
bash aplicar_023.sh
```

Debe terminar en `023 APLICADA Y VERIFICADA`. Para revertir: `bash aplicar_023.sh revertir`.

2. **Portal:** vuelve a armar e instalar el portal con el kit de siempre (`deploy/portal/armar_kits.py` → `pegaso-kit-portal-servidor.tgz` → `instalar_portal.sh`). Trae la pestaña **Activos**.

## Cómo comprobarlo

En el portal, la pestaña **Activos** muestra el inventario con filtros por criticidad, estado y texto; la criticidad influye en la prioridad (regla A1). Es de solo lectura: para editar el inventario, por ahora se hace en la base.
