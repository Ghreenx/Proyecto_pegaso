# Guía: apuntar el pipeline de 5 min al modelo congelado (punto 5 del tutor)

Durante la evaluación (desde el **lunes 9 a las 00:00**), el pipeline de 5 minutos usa el
**modelo congelado** en vez del operativo. El Isolation Forest es **pasivo** (solo detecta, no
actúa sobre la red), así que el cambio no afecta a la operación: solo fija qué modelo puntúa las
anomalías. Es reversible y se deshace después del 13.

El scorer (`ndr/score_iforest.py`) carga el modelo de `/opt/ndr/isolation_forest_p5.joblib` **en
cada corrida**, así que basta con sustituir ese archivo; la siguiente corrida de 5 min ya usa el
nuevo modelo. No hace falta reiniciar ningún servicio (si tu pipeline fuera un proceso residente
que carga el modelo una sola vez, reinícialo tras el cambio).

## Antes: anota el sha256 del operativo

```bash
sha256sum /opt/ndr/isolation_forest_p5.joblib
```

Apunta ese valor en el manifiesto (`docs/fase5/manifiesto-evaluacion.md`, §1 y §2, fila "operativo").

## El lunes 9 a las 00:00: apuntar al congelado

Copia el script al sensor y, como root:

```bash
bash apuntar_congelado.sh apuntar
```

Hace un respaldo del operativo en `/opt/ndr/isolation_forest_p5.operativo.joblib`, copia el
congelado a la ruta del pipeline e imprime los dos sha256. Comprueba que el sha256 de
`/opt/ndr/isolation_forest_p5.joblib` sea el del congelado
(`e7bbe2b33877a70bcfde6540696b49d64eaad0fcfe37645a07157c1e79843590`) y anótalo en el manifiesto.

Confirma que la siguiente corrida usó el nuevo modelo (p. ej. en el log del scorer o en
`/opt/ndr/iforest_p5_results.csv` tras los 5 min).

## Después del 13: restaurar el operativo

```bash
bash apuntar_congelado.sh restaurar
```

Vuelve a dejar el operativo en la ruta del pipeline. Apunta el sha256 restaurado en el manifiesto.

> El nombre del congelado se puede cambiar con la variable `FROZEN` si usas otro archivo:
> `FROZEN=/opt/ndr/congelado/otro.joblib bash apuntar_congelado.sh apuntar`.
