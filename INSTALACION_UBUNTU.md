# Instalación y despliegue de PEGASO en Ubuntu

Guía para montar PEGASO **desde cero** en Ubuntu. Sigue los pasos **en orden**; cada paso se
corresponde con una carpeta numerada de este repositorio, donde están los scripts y el detalle.

> **Convenciones**
> - Las direcciones son **marcadores**: `N8N-DB` (base de datos + orquestador), `SENSOR` (sensor de
>   red), `WAZUH` (recolección), `PORTAL` (portal web), `MODELO-LOCAL` (modelo de lenguaje local).
>   Sustitúyelos por las IP/nombres de tu red (plantilla en [`CONFIGURACION/`](CONFIGURACION/)).
> - Los componentes pueden ir en **una o varias máquinas**. El reparto mínimo probado usa máquinas
>   separadas para sensor, recolección, base de datos+n8n y portal.
> - Los scripts de despliegue («kits») se ejecutan por **SSH como usuario `pegaso`** (con `sudo` solo
>   para `docker`). Son **idempotentes**: se pueden repetir sin romper nada.
> - **[P]** marca un valor o comando que debes **confirmar en tu entorno** (versión, ruta o clave).

## Requisitos

| Elemento | Versión | Nota |
|---|---|---|
| Ubuntu Server | 22.04 o 24.04 LTS [P] | en cada máquina |
| Docker + Docker Compose | reciente [P] | base de datos, n8n y portal corren en contenedores |
| Python | 3.12 [P] | normalizador, compuerta, scripts de la NDR y portal |
| PostgreSQL | 17 | en contenedor (`pegaso-postgres`) |
| n8n | 2.41.x [P] | en contenedor (`pegaso-n8n`) |
| Acceso | SSH como `pegaso`, con `sudo` para `docker` | — |

> Las versiones marcadas [P] deben confirmarse contra el entorno real (ver `VERSIONES.md` §5).

## Orden de instalación

### Paso 0 · Preparar cada máquina
Instala Docker, Docker Compose y Python 3.12 en las máquinas que correspondan. Copia este
repositorio a cada una (por ejemplo con `scp` a `/tmp` y luego al directorio de trabajo).
Prepara las variables de entorno a partir de las plantillas de [`CONFIGURACION/`](CONFIGURACION/).

### Paso 1 · Base de datos y orquestador (`N8N-DB`)
Carpeta: [`01-base-datos-y-n8n/`](01-base-datos-y-n8n/)
1. Levanta `pegaso-postgres` y `pegaso-n8n` con el `compose.yaml` del paso.
2. Fija las variables de entorno (ver plantilla).
3. Aplica las **migraciones en orden 001 → 050** (cada una con su *rollback*):
   ```bash
   for f in 01-base-datos-y-n8n/migraciones/0*.sql; do
     case "$f" in *_rollback.sql) continue;; esac
     echo ">> $f"
     docker exec -i pegaso-postgres psql -U "$POSTGRES_USER" -d pegaso < "$f"
   done
   ```
4. Comprueba que se aplicaron: `SELECT version FROM pegaso_schema_migrations ORDER BY version;`

### Paso 2 · Sensor de red y NDR (`SENSOR`)
Carpeta: [`02-sensor-ndr/`](02-sensor-ndr/)
1. Despliega Zeek/Suricata y los scripts de la NDR (`deploy-sensor.sh`).
2. Coloca el **binario del modelo** Isolation Forest congelado en `/opt/ndr/` y verifica su huella
   (`VERSIONES.md` §1). El binario **no** viene en el repositorio.
3. Activa el temporizador `systemd` de la NDR (`pegaso-ndr.timer`, cada 5 min).

> La configuración y las reglas reales de Suricata se toman del sensor en vivo [P]; en el repositorio
> hay solo notas y plantillas (revisar que no lleven IP ni credenciales antes de incluirlas).

### Paso 3 · Recolección (`WAZUH`)
Carpeta: [`03-recoleccion-wazuh/`](03-recoleccion-wazuh/)
1. Instala el **normalizador**, la **compuerta** (gate), el **dispatcher** y la **tubería** de
   ingesta (`deploy-wazuh.sh` / `wazuh-despliegue/`).
2. Conecta el **syslog del cortafuegos** a Wazuh.
3. Activa los temporizadores `systemd` (`pegaso-pipeline`, `pegaso-destination-discovery`,
   `pegaso-evidence-retriever`).

### Paso 4 · Inteligencia de amenazas (`N8N-DB`)
Carpeta: [`04-inteligencia-amenazas/`](04-inteligencia-amenazas/)
1. Despliega la carga programada de IOC (ThreatFox y URLhaus cada 6 h).
2. Añade las claves de API por **variable de entorno** (plantilla; AbuseIPDB con umbral 25).

### Paso 5 · IA que explica (`N8N-DB` + `MODELO-LOCAL`)
Carpeta: [`05-ia-analista/`](05-ia-analista/)
1. Importa los **workflows de n8n** (IA v0.5 y v0.6) y configura las credenciales.
2. Instala el modelo local (Ollama con `qwen3:4b-instruct`) para P1/P0.
3. Configura la clave de **Groq** (`gpt-oss-120b`) para P2+ por variable de entorno; si Groq falla
   o se agota el cupo, el trabajo pasa al modelo local automáticamente.

### Paso 6 · Portal del analista (`PORTAL`)
Carpeta: [`06-portal/`](06-portal/)
1. Despliega el portal (FastAPI) detrás de un proxy con **TLS** (`portal-despliegue/`).
2. Aplica las vistas del portal y la cuenta de solo lectura en la base (si no se hizo en el paso 1).
3. Crea la **cuenta inicial** del analista (la contraseña la pones tú; no hay credenciales en el
   repositorio).

### Paso 7 · Endurecimiento
Carpeta: [`07-endurecimiento/`](07-endurecimiento/)
Aplica las medidas de seguridad: fijar la imagen de n8n y cerrar el modelo local tras el cortafuegos.

## Verificación de extremo a extremo

1. El sensor genera eventos y el temporizador de la NDR corre cada 5 min.
2. Wazuh recibe y el normalizador + compuerta escriben en `security_events` (ruta `candidate`).
3. n8n agrupa en episodios, aplica la prioridad y encola el análisis de IA.
4. El portal muestra los episodios con su prioridad, evidencias y la explicación de la IA
   (pendiente de revisión humana).

> Detalle de cada comprobación: en el `README.md` de cada carpeta.
