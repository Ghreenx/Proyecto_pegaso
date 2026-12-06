# 02 · Sensor de red y NDR (Zeek/Suricata + Isolation Forest)

El sensor (`SENSOR`) observa el tráfico con **Zeek** y **Suricata** y ejecuta la **NDR**: cada 5
minutos calcula rasgos del tráfico y puntúa la rareza con un modelo **Isolation Forest** congelado.

## Contenido

| Ruta | Qué es |
|---|---|
| `modelo-isolation-forest/scripts/` | scripts de la NDR (`build_features.py`, `score_iforest.py`, `build_behavioral_evidence.py`) y los kits de despliegue (`deploy-ndr/`) |
| `modelo-isolation-forest/observado/` | inventario y **huella SHA-256** del modelo operativo (el binario **no** se incluye) |
| `suricata/local.rules` | plantilla de reglas locales de Suricata |

## Pasos

1. Instala Zeek y Suricata en el sensor y aplica la NDR con el kit de `modelo-isolation-forest/scripts/deploy-ndr/`.
2. Coloca el **binario del modelo** congelado en `/opt/ndr/isolation_forest_p5.joblib` y comprueba su
   huella (ver `../VERSIONES.md` §1). El binario se respalda aparte porque está fuera de versión.
3. Activa el temporizador de la NDR (`../03-recoleccion-wazuh/systemd/pegaso-ndr.timer`, cada 5 min).

> La configuración y las reglas ET reales de Suricata se toman del sensor en vivo **[P]**; aquí solo
> hay una plantilla. El modelo tiene 16 características, ventanas de 5 min y está **congelado** (no se
> reentrena).
