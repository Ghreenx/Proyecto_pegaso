# Kit n8n — Propuesta de relaciones multifuente (wf-2b-v2)

**Objetivo:** añadir al workflow *PEGASO - Ingest Candidate* un nodo que, tras crear o
actualizar el episodio, proponga relaciones multifuente (anomalía↔IDS/flujo, NAT) llamando a
`public.pegaso_propose_relations_safe_v1(incident_id)`.

**No se despliega ni se importa en producción.** Se aplica sobre la **copia de pruebas** (o se
revisa conjuntamente) y el workflow publicado del repositorio **no se modifica** en esta etapa:
el nodo se entrega especificado aquí y como SQL en
`n8n/workflows/cambios-2b/nuevo/propose_cross_source_relations.sql`.

## Requisito previo
Migraciones **032, 033 y 034** aplicadas en la base de esa copia (la 034 crea la envoltura
`pegaso_propose_relations_safe_v1`).

## Nodo a añadir
- **Nombre:** `Propose Cross-Source Relations`
- **Tipo:** Postgres → *Execute a SQL query* (mismo tipo y credencial `Postgres account` que
  `Create or Update Incident`).
- **Consulta:** el contenido de `propose_cross_source_relations.sql`
  (`SELECT public.pegaso_propose_relations_safe_v1(({{ $json.incident_id }})::bigint) ...`).
- **Entrada:** se conecta desde la **salida de `Create or Update Incident`** (de ahí toma
  `incident_id`).
- **Terminal:** su salida **no alimenta** ningún nodo posterior (rama terminal), para no
  intercalarse en el flujo de contexto/IA.

## No bloqueante (doble garantía)
1. **En la base:** la función es una envoltura con `EXCEPTION WHEN OTHERS` → ante cualquier
   error avisa (WARNING) y devuelve `-1`; **nunca lanza**. El episodio ya está creado por el
   nodo anterior, en su propia sentencia.
2. **En n8n:** además, en el nodo marca **Settings → On Error → "Continue (using error output)"**
   y **Retry On Fail = off**. Así, aun si la conexión fallara, el resto del flujo no se ve afectado.

## Bidireccional, idempotente y tolerante a eventos tardíos
- **Bidireccional:** `pegaso_propose_relations_v1` descubre vecinos tanto si este episodio es la
  anomalía como si es el IDS/flujo/FortiGate (y NAT cruza hosts). Da igual qué evidencia llegue
  primero: el nodo corre para el episodio que cada evento crea o amplía.
- **Idempotente:** `ON CONFLICT (incident_id_a, incident_id_b, relation_type) DO NOTHING/UPDATE`
  (solo sube de nivel una relación `candidate`). Reejecutar no duplica.
- **Eventos tardíos:** un evento que amplía un episodio vuelve a disparar el nodo; para un
  re-barrido de una ventana (reproceso) está `public.pegaso_propose_relations_window_v1(desde, hasta)`.

## Verificación (sin importar a producción)
- La lógica SQL del nodo está probada en `deploy/test/correlacion-multifuente/` (copia efímera):
  `run_fullstack_efimero.sh` aplica 032–034 y `pruebas_034.sql` comprueba que la envoltura no
  bloquea y que la propuesta corre tras crear el episodio.
- La ejecución real en n8n se valida en la copia de pruebas al importar el workflow con el nodo
  añadido (fuera de producción).
