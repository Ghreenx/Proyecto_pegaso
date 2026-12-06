/* PEGASO - Ingest Candidate - "Propose Cross-Source Relations" - wf-2b-v2 (2026-11-18)
   Nodo NUEVO del carril candidate. Se ejecuta DESPUÉS de "Create or Update Incident"
   (que ya creó/actualizó el episodio y devuelve incident_id). Propone relaciones
   multifuente para ese episodio (anomalía<->IDS/flujo, NAT), de forma bidireccional
   e idempotente, mediante la ENVOLTURA NO BLOQUEANTE: si algo falla, devuelve -1 y
   NO lanza error, así que nunca impide la ingesta ni la creación del episodio.
   No escala prioridad por sí solo (las relaciones quedan en estado 'candidate'). */
SELECT public.pegaso_propose_relations_safe_v1(({{ $json.incident_id }})::bigint) AS relaciones_propuestas;
