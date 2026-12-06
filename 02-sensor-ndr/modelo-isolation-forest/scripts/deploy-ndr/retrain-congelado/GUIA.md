# Guía: Isolation Forest congelado para la evaluación (Fase 5)

Objetivo: entrenar **una vez** el Isolation Forest con un **rango de fechas fijo**, dejarlo **congelado**
para toda la evaluación, y guardar sus **metadatos** (fechas, nº de ventanas, regla de exclusión de
pruebas, versión de scikit-learn, sha256) y un **reporte de ventanas anómalas por host**.

Aprobado por Leonardo el 2026-11-01 (`docs/fase5/razonamiento-casos-diseno.md`). El rango de fechas lo
eliges tú al ejecutar, según los archivos de Zeek disponibles. **No toca** el modelo operativo ni la base.

Archivos del kit:
- `train_iforest_frozen.py` — entrena con el rango, excluye las ventanas de prueba, escribe modelo + `metadata.json` + reporte por host.
- `exportar_ventanas_prueba.sql` — exporta de PostgreSQL (solo lectura) las ventanas de prueba a excluir.

## Paso 0: elegir el rango

En el sensor, mira qué días de `conn.log` hay archivados:

```bash
ls /opt/zeek/logs/ | grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' | sort
```

Elige un rango (de inicio a fin, inclusive) que tenga archivos. El `conn.log` del día en curso está en
`/opt/zeek/logs/current/`: para un rango que incluya hoy, deja que Zeek rote primero o excluye hoy.

## Paso 1: exportar las ventanas de prueba (servidor n8n, solo lectura)

En el servidor de PostgreSQL (n8n), como root:

```bash
docker exec -i pegaso-postgres sh -c 'exec psql -X -At -U "$POSTGRES_USER" -d pegaso' < exportar_ventanas_prueba.sql > ventanas_prueba.csv
```

Copia `ventanas_prueba.csv` al sensor (como usuario pegaso, a /tmp):

```bash
scp ventanas_prueba.csv pegaso@SENSOR:/tmp/
```

Si no hay ninguna ventana de prueba, el CSV solo trae la cabecera; el entrenamiento no excluye nada (y lo anota como 0).

## Paso 2: entrenar el modelo congelado (en el sensor)

Copia el script al sensor (como usuario pegaso, a /tmp) y ejecútalo con el Python que tenga scikit-learn
(el mismo que usa el pipeline NDR). Ajusta el rango a lo que elegiste en el Paso 0:

```bash
python3 /tmp/train_iforest_frozen.py --from 2026-10-01 --to 2026-10-14 \
    --logs-dir /opt/zeek/logs --exclude /tmp/ventanas_prueba.csv --out-dir /opt/ndr/congelado
```

Termina imprimiendo el nº de ventanas, las excluidas, las anomalías, la versión de scikit-learn y el sha256.

## Paso 3: revisar metadatos y reporte

En `/opt/ndr/congelado/` quedan tres archivos con el rango en el nombre:
- `isolation_forest_p5_frozen_<rango>.joblib` — el modelo congelado.
- `metadata_<rango>.json` — rango, nº de ventanas, nº excluidas, regla de exclusión, hiperparámetros, versión de scikit-learn y **sha256**.
- `anomalias_por_host_<rango>.csv` — proporción de ventanas anómalas por host (ordenado de mayor a menor). Sirve para ver qué hosts dominan las anomalías (p. ej. la virtualización).

Copia los tres al PC para la tesis (como usuario pegaso):

```bash
scp pegaso@SENSOR:/opt/ndr/congelado/metadata_*.json pegaso@SENSOR:/opt/ndr/congelado/anomalias_por_host_*.csv "$env:USERPROFILE\Downloads\"
```

## Paso 4: fijar el modelo congelado

El `.joblib` **no** se versiona en Git (como el operativo): respáldalo aparte junto con su sha256 del
`metadata.json`. Ese modelo es el que se usa para **toda** la evaluación; no se vuelve a entrenar.

## Notas

- Mismas 16 características e hiperparámetros que el modelo operativo (200 árboles, `contamination="auto"`,
  `random_state=42`). La lógica de características está copiada de `ndr/build_features.py`; si esa cambia, hay
  que reflejarlo en `train_iforest_frozen.py`.
- El entrenamiento solo lee los `conn.log` del rango y escribe en `--out-dir`. No escribe en PostgreSQL ni
  cambia el modelo operativo ni el pipeline de cada 5 minutos.
