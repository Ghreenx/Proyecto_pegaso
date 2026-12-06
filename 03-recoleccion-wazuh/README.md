# 03 · Recolección (Wazuh + normalizador + compuerta)

La recolección (`WAZUH`) recibe las alertas de Wazuh y el syslog del cortafuegos, las **normaliza**
al esquema interno, decide con la **compuerta** qué se guarda y qué es ruido, y preserva el registro
original en la **caja fuerte**.

## Contenido

| Ruta | Qué es |
|---|---|
| `normalizador/normalizer/` | el normalizador (esquema 1.0) |
| `normalizador/dispatcher/` | el *dispatcher* que envía a n8n |
| `normalizador/pipeline/` | la tubería de ingesta |
| `normalizador/local_rules.xml` | reglas locales de Wazuh |
| `despliegue/` | kits de despliegue: `discovery-origen/`, `gate-v11/` (la compuerta), `normalizador-anomalia/` |
| `systemd/` | servicios y temporizadores (`pegaso-pipeline`, `pegaso-destination-discovery`, `pegaso-evidence-retriever`, `pegaso-ndr`) |
| `caja-fuerte/` | copiador de evidencias (automática y de rescate) |

## Pasos

1. Instala el **normalizador**, la **compuerta** (gate v1.1), el **dispatcher** y la **tubería** con
   los kits de `despliegue/`.
2. Conecta el **syslog del cortafuegos** a Wazuh (recuerda fijar `TU_SERIE_FORTIGATE`).
3. Copia los servicios de `systemd/` y activa sus temporizadores.
4. Activa la **caja fuerte** (`caja-fuerte/`) para preservar el registro original de cada evento.

> La compuerta tiene 5 rutas: `candidate`, `context`, `health`, `review`, `suppress`. Solo lo que
> entra como `candidate`/`context` se conserva como evento.
