# 04 · Inteligencia de amenazas (TI / IOC)

Enriquece los eventos con **indicadores de compromiso** (IOC) y reputación de IP. Carga feeds de
**ThreatFox** y **URLhaus** cada 6 horas y consulta **AbuseIPDB** para la reputación.

## Contenido

| Ruta | Qué es |
|---|---|
| `colectores/ti/` | colectores de inteligencia de amenazas |
| `colectores/ioc/` | carga de IOC |
| `despliegue/feeds/` | kit de despliegue de los feeds programados (systemd) |

## Pasos

1. Despliega los colectores de `despliegue/feeds/` (carga programada de ThreatFox y URLhaus cada 6 h).
2. Define `ABUSEIPDB_API_KEY` por variable de entorno (ver `../CONFIGURACION/`). El umbral de reporte
   usado es 25.

> Los **flujos de n8n** de TI (AbuseIPDB) están en `../01-base-datos-y-n8n/n8n-workflows/abuseipdb-a7/`
> y `abuseipdb-b1/`; impórtalos y actívalos en n8n en esta etapa.
