# Direcciones (marcadores → tu red)

El repositorio **no trae IP ni nombres de equipos reales**: usa marcadores. Antes de desplegar,
sustituye cada marcador por el valor de tu red en `compose.yaml`, en los scripts de despliegue y en
las variables de entorno (`CONFIGURACION/variables.env.ejemplo`).

| Marcador | Qué representa | Qué poner |
|---|---|---|
| `N8N-DB` | servidor con PostgreSQL + n8n | IP o nombre del servidor |
| `SENSOR` | sensor de red (Zeek/Suricata + NDR) | IP o nombre del sensor |
| `WAZUH` | servidor de recolección (Wazuh) | IP o nombre |
| `PORTAL` | servidor del portal web | IP o nombre |
| `MODELO-LOCAL` | servidor del modelo local (Ollama) | IP o nombre |
| `RED-INT-*` | subredes internas de ejemplo | tus subredes |
| `TU_SERIE_FORTIGATE` | número de serie del FortiGate | el serie real (formato `FGT...`) |

> Para pruebas con datos de ejemplo, usa los **rangos de documentación** (`198.51.100.0/24`,
> `203.0.113.0/24`, `192.0.2.0/24`) en lugar de direcciones reales.
