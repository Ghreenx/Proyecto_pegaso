# Versiones de PEGASO

> Historial real del trabajo, ordenado para la entrega. Sale de `git` y de los archivos del proyecto.
> Las direcciones internas que aparecían en dos mensajes de commit se sustituyen aquí por el marcador
> `PORTAL`. **No se ha reescrito el historial de Git**; esto es su presentación ordenada.

## 1. Versión que se entrega

| Dato | Valor |
|---|---|
| Versión | **1.0 — congelada para la tesis** |
| Rama | `fase5/correlacion-multifuente` |
| Commit (HEAD) | `32d4077` (2026-11-21, 19:05 UTC−5) |
| Nº de commits sobre `main` | 72 |
| Migraciones de base de datos | 52 archivos (001 → 050, con sus *rollback*) |
| Modelo Isolation Forest (huella) | `73c4b3d5abb0bbdd12f892c24d5d7624b41670be2b959928a5bee3cd322d0232` |
| Binario del modelo | `/opt/ndr/isolation_forest_p5.joblib` (1 141 925 bytes; **fuera de versión**) |

> Para reconstruir el entorno exacto hacen falta **el código de esta versión** y **el binario del
> modelo con esa huella** (se respalda aparte porque está en `.gitignore`).

## 2. Hitos del desarrollo (cómo se llegó a la v1.0)

Son hitos **reales**, verificables en las migraciones y en el historial de commits. Actualmente el
repositorio **no tiene etiquetas (tags)**; si quieres, en el repositorio de entrega se pueden crear
etiquetas por hito (sin inventar fechas), tomando el commit real donde terminó cada uno.

| Hito | Migraciones | Qué aporta |
|---|---|---|
| **H1 · Base del sistema** | 001–012 | eventos de seguridad, correlación, episodios, inventario de activos, inteligencia de amenazas, trazabilidad, permisos, caja fuerte de evidencias, **prioridad v1** (009 → 010 r2 → 012 r3) y cola de IA v0.5 |
| **H2 · Portal del analista** | 013–025, 030 | aplicación del portal, AbuseIPDB, motivo de TI, cola de consultas de TI, rasgos de comportamiento, anomalía (percentil/destinos), panel, activos, reutilización de casos (CBR) y escenarios |
| **H3 · Correlación y compuerta** | 027–037 | estadísticas de ruta de la compuerta, ventanas de escenarios, exportación, análisis de formatos, **relaciones multifuente (032)**, alcance de corroboración C1/C2 (033), integración multifuente (034), corroboración automática C2 (035) y **endurecimiento de la correlación (037)** |
| **H4 · Fase 5: criticidad con Isolation Forest** | 039–050 | corroboración por IF (039), prioridad de reconocimiento (040), `community_id` (041), fuerza bruta SSH (042), C3 generalizado (043), *timeout* del proponedor (044), corroboración de host C3 (045), **el IF rescata INDETERMINADOS (046)**, **campaña por actor (047)**, **el IF llega a P4 (048)**, instantánea de relaciones del portal (049) y **mapeo de ataques MITRE ATT&CK (050)** |

Además, `priority_v1_snapshot.sql` conserva una foto de la política de prioridad.

## 3. Historia de commits de la Fase 5 (los 72, del más nuevo al más viejo)

> Historial verificado (`git log`). Se agrupa por tema para leerlo mejor; el orden real es cronológico
> inverso.

### Criticidad por Isolation Forest (lo más reciente)
```
32d4077  C6, el IF llega a P4 (migracion 048)
313d553  C5, criticidad por campana del IF (migracion 047)
b04e468  C4, el IF rescata INDETERMINADOS (migracion 046)
e03f15e  C3 con corroboracion de host del IF (migracion 045)
4ae1674  fuerza bruta SSH (R2=P2), C3 generalizado y blindaje del proponedor
672ea1d  correlacion multifuente, correcciones post-ATA y evaluacion
26960fc  razonamiento basado en casos (CBR), contencion y modelo IF congelado
```
### Modelos de IA y lenguaje del analista
```
973edee  prueba de modelos locales (se mantiene qwen3:4b-instruct)
de2ff0a  ficha tecnica del prototipo (sin datos internos)
835db1c  IA P1/P0, acotar el carril bajo a lo reciente (7 dias)
eab87d1  IA para prioridades bajas (P1/P0) con el modelo local
3cb1e36  mejora el prompt del respaldo local (ejemplo few-shot, keep-alive)
dc724ba  kit de revision del modelo local terminado y probado (solo lectura)
02cc11e  borrador sin probar: revision del modelo local (en pausa)
b2a1ecc  diseño de la comparacion del modelo local con Groq
744ed2f  estado en produccion del lenguaje del analista y de la IA v0.6
f3cd7aa  primer analisis real con Groq (episodio de ejemplo, ~2800 tokens, 2,5 s)
ff35edc  lenguaje del analista en el portal (diseño A aprobado)
234d7c0  borrador completo del glosario del analista
433f90b  resultado del paso 3 de la IA v0.6
ef89881  resultados del paso 1 de la IA v0.6 (nodos 57/57 en n8n)
0e49986  IA v0.6 con Groq (gpt-oss-120b) y respaldo local
306b559  comparacion de proveedores de IA
bac92ac  decisiones sobre la IA (Groq, datos tal cual)
86c9870  diseño del lenguaje del analista y de la IA externa
9bbf387  la GPU de entrada no acelera el modelo local; requisitos de una GPU util
345d46a  explorador de eventos; VM del modelo local con GPU
```
### Portal del analista
```
c553553  quitar secciones "pronto" del menu y diseñar Informes
6b0f7a7  pantalla de Activos (inventario, solo lectura) y migracion 023
d4a77ad  rediseño visual del portal (barra lateral clara, logo, favicon, QR MFA)
3f437d5  gestion de cuentas desde la web (etapa 2 §3)
793106b  pestaña de inicio (tablero) y migracion 022
786f237  explorador de eventos estilo campo=valor y kit de la migracion 021
6f4bfbf  etapa 2 — visualizacion (§2) y adecuacion de eventos (§5)
caf74b4  puntuacion de la anomalia interpretada y con grafico en el portal
53c68eb  el portal muestra por que un evento es anomalo (migracion 018)
c8446b5  ficha del evento a medida por tipo (anomalia vs flujo)
beb3d4b  puertos por cada destino en la anomalia
6703a0b  la anomalia muestra cuales destinos y puertos
599d547  nivel de rareza corto y profesional en la ficha del evento
f49486b  resultados de la 2.ª instalacion del portal (HTTPS correcto)
b01384a  corrige el destino del proxy y reinstalacion idempotente
9124b71  resultados del kit del portal en el servidor de base de datos (013, TLS, pg_hba, proxy)
26e51c8  kits de despliegue del portal
ffefda9  resultados de la revision del servidor del portal PORTAL
cbb6517  kit de revision (solo lectura) del servidor del portal PORTAL
037621e  "Descubrir eventos" al estilo del Discover de Wazuh
add2c2d  etapa 1: aplicacion del portal del analista (probada en local)
23c1e8f  etapa 1: migracion 013 (vistas del portal, cuenta de solo lectura)
0b90c56  auditoria del servidor para el portal y diseño propuesto
da93c12  kit de auditoria para el portal del analista (solo lectura)
```
### Sensor NDR, cobertura y endurecimiento
```
ce25fb5  documentar la auditoria de cobertura del sensor
79c57a7  auditoria de cobertura generalizada a todos los puertos
883707c  hardening #4 y #3 documentados como limitaciones acotadas
3fceed9  hardening #2, cerrar el modelo local con cortafuegos (desplegado y validado)
4a909a0  hardening #1, kit para fijar la imagen de n8n
f3d1f89  kits de despliegue de la NDR y el normalizador (Parte 2)
f99b45a  corrige aplicar_018.sh (parentesis de mas en la verificacion SQL)
b801cd0  kit de auditoria de cobertura del sensor (solo lectura)
1efb397  guiones del video y plan de pruebas de deteccion
```
### Inteligencia de amenazas (TI / IOC)
```
4eeca91  registrar la medicion del cupo de AbuseIPDB (B1) en un dia completo
8b3c0f6  datos de las IP buenas en el portal (017) y auditoria de una fuente de TI
99203d0  AbuseIPDB B1 en produccion (reserva, ritmo, cola por IP y dia, cache)
c1571d5  motivo de la TI en el recuadro «Tipo de amenaza» (015)
49ddbc0  AbuseIPDB etapa 1 en produccion (motivo de reportes, umbral 25)
6ab2252  seccion A (IOC programados y vigentes, portal actualizado, v0.6)
c06c48e  carga programada de IOC de ThreatFox y URLhaus cada 6 horas (systemd)
d33e1a4  auditoria de la TI: resultados (ThreatFox/URLhaus sin actualizar; AbuseIPDB sin cupo)
30e859f  auditoria de la TI: revision de solo lectura de la actualizacion de IOC
f07c45b  comparacion del registro de una fuente con los eventos normalizados
```

## 4. Diferencia con la rama `main`

```
git diff --stat main...HEAD   →   633 archivos, +52 448 / −50 líneas
```

El grueso del cambio está en `portal/` (app, plantillas y pruebas), `n8n/` (workflows, migraciones,
TI), `ndr/` (modelo congelado y guías) y `wazuh/normalizer/` (normalizador y compuerta). La rama
`main` **no** representa el sistema actual.

## 5. Cómo verificar que un entorno coincide con la v1.0 [P]

```bash
# código
git rev-parse --short HEAD                      # debe dar 32d4077 (o su descendiente)
# modelo congelado en el sensor
sha256sum /opt/ndr/isolation_forest_p5.joblib   # debe dar 73c4b3d5...0232
# migraciones aplicadas en la base
psql -d pegaso -c "SELECT version FROM pegaso_schema_migrations ORDER BY version;"
```
