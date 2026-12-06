# Kit: características de la anomalía en el portal (migración 018)

Hace que el portal muestre **por qué** un equipo se marcó como anómalo: las 16 características del Isolation Forest (conexiones, destinos, puertos, intentos fallidos S0, volumen) que hoy se guardan pero no se ven.

**No toca nada del motor.** El dato ya existe en `security_events.extensions.behavioral.features` (llega por la regla 100200 de Wazuh). 018 solo crea una **vista de solo lectura** `portal.evento_anomalia`. No cambia `portal.eventos`, ni tablas, datos, n8n ni reglas.

## Qué incluye

| Archivo | Para qué |
|---|---|
| `018_portal_behavioral_features.sql` | La vista `portal.evento_anomalia` (lectura para `pegaso_portal`) |
| `018_rollback.sql` | Quita la vista |
| `checks_018.sql` | Comprobaciones de solo lectura (se deshacen) |
| `aplicar_018.sh` | Comprobaciones, respaldo, ensayo, `APLICAR` y verificación |

## Cómo se aplica

1. **Base de datos** (servidor n8n, como root, en una sesión interactiva):

```bash
bash aplicar_018.sh
```

Hace respaldo completo, un ensayo que se deshace, pide escribir `APLICAR` y verifica. Para revertir: `bash aplicar_018.sh revertir`.

2. **Portal** (con el kit de siempre): vuelve a armar e instalar el portal para que muestre el recuadro nuevo. El portal sin 018 sigue funcionando; solo que no muestra el recuadro.

## Cómo comprobarlo

Abre un evento de **Isolation Forest** en el portal (por ejemplo, uno de la bandeja con regla B1). Debajo de la ficha verás el recuadro **«Por qué se marcó como anómala»** con las características de esa ventana de 5 minutos; las que suelen indicar escaneo o fuerza bruta (muchos destinos/puertos distintos, intentos sin respuesta) aparecen resaltadas.
