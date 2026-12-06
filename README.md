# PEGASO — Repositorio de entrega

**PEGASO** es un prototipo de **detección y priorización de incidentes de seguridad** (NDR/SIEM).
Toma las alertas de la red y del cortafuegos, las **normaliza**, descarta el ruido con una
**compuerta** de decisión, las **agrupa en episodios**, les asigna una **prioridad** (P0–P4) con
reglas deterministas apoyadas por un modelo de **Isolation Forest** para la criticidad, y redacta una
**explicación para el analista** con un modelo de lenguaje, **siempre bajo revisión humana**.

Este repositorio está ordenado con **dos objetivos**:

1. **Que sea replicable:** se puede instalar y desplegar en **Ubuntu desde cero** siguiendo las
   carpetas en orden.
2. **Que muestre el versionamiento:** el historial del trabajo está ordenado y limpio en
   [`VERSIONES.md`](VERSIONES.md).

## Cómo usar este repositorio

1. Lee **[`INSTALACION_UBUNTU.md`](INSTALACION_UBUNTU.md)** — la guía de principio a fin.
2. Sigue las carpetas **en orden** (`01` → `07`); cada una trae su propio `README.md` con los pasos
   y los scripts de ese componente.
3. Copia las plantillas de **[`CONFIGURACION/`](CONFIGURACION/)** y rellénalas con tus valores
   (direcciones, claves). **Ningún archivo trae credenciales ni direcciones reales.**
4. Consulta **[`VERSIONES.md`](VERSIONES.md)** para ver la evolución del proyecto.

## Arquitectura (resumen)

```
   Sensor (Zeek + Suricata)  ─┐
                              ├─► Wazuh ─► Normalizador ─► Compuerta ─► n8n ─► PostgreSQL ─► Portal
   Cortafuegos (syslog)      ─┘                                         │
                                                                        ├─ Inteligencia de amenazas (IOC)
                                                                        ├─ Modelo Isolation Forest (criticidad)
                                                                        └─ IA que explica (Groq / modelo local), con revisión humana
```

## Mapa del repositorio (en orden de instalación)

| Carpeta | Componente | Qué contiene |
|---|---|---|
| `01-base-datos-y-n8n/` | PostgreSQL + n8n | base de datos, migraciones en orden y orquestador |
| `02-sensor-ndr/` | Sensor | Zeek/Suricata, scripts de la NDR y el modelo Isolation Forest |
| `03-recoleccion-wazuh/` | Wazuh | normalizador, compuerta, dispatcher y tubería de ingesta |
| `04-inteligencia-amenazas/` | TI | carga programada de IOC (ThreatFox, URLhaus, AbuseIPDB) |
| `05-ia-analista/` | IA | workflows de análisis con Groq y respaldo local (Ollama) |
| `06-portal/` | Portal | aplicación web del analista (FastAPI) y su despliegue con TLS |
| `07-endurecimiento/` | Seguridad | medidas de endurecimiento del entorno |
| `CONFIGURACION/` | — | plantillas de variables y direcciones (sin secretos) |

## Privacidad y seguridad

- **Sin IP internas, sin nombres de equipos y sin credenciales reales.** Las direcciones aparecen como
  marcadores (`WAZUH`, `SENSOR`, `N8N-DB`, `PORTAL`, `MODELO-LOCAL`) y las claves van por plantilla.
- El **binario del modelo** Isolation Forest no se incluye (pesa ~1,1 MB y va fuera de versión); se
  documenta su **huella SHA-256** para poder verificarlo.

## Qué NO es este repositorio

- No es el entorno de producción ni una copia de sus datos.
- No es el documento de tesis: es el **código y la configuración ordenados** para instalar, desplegar
  y evaluar el prototipo, y para evidenciar el versionamiento.
