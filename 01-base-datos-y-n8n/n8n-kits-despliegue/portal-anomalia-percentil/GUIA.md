# Kit: percentil de la puntuación de la anomalía (migración 019)

Hace que el portal pueda decir «**más rara que el N % de las anomalías**» en vez de un número suelto como `0.674514`. El percentil se calcula con **tus propios datos** (las anomalías registradas), no con niveles inventados; el umbral 0,50 sigue siendo el del método Isolation Forest.

**No toca el motor.** 019 solo **amplía la vista** `portal.evento_anomalia` con una columna calculada (`percentil`). No cambia tablas, datos, n8n ni reglas. Requiere la 018.

## Qué incluye

| Archivo | Para qué |
|---|---|
| `019_portal_anomalia_percentil.sql` | Añade la columna `percentil` a la vista |
| `019_rollback.sql` | Vuelve la vista a la de 018 |
| `checks_019.sql` | Comprobaciones de solo lectura (se deshacen) |
| `aplicar_019.sh` | Comprobaciones, respaldo, ensayo, `APLICAR` y verificación |

## Cómo se aplica

1. **Base de datos** (servidor n8n, como root):

```bash
bash aplicar_019.sh
```

Debe terminar en `019 APLICADA Y VERIFICADA`. Para revertir: `bash aplicar_019.sh revertir`.

2. **Portal:** vuelve a armar e instalar el portal con el kit de siempre (trae el gráfico de rareza y el texto interpretado en la ficha del evento).

## Cómo comprobarlo

Abre un evento de Isolation Forest: verás el **gráfico de rareza** con el marcador en la puntuación, y un texto como «rareza 0,67 · por encima del umbral 0,50 · más rara que el 88 % de las anomalías».
