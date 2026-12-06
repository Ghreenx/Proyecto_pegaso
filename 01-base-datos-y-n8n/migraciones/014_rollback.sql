-- =====================================================================
-- PEGASO 014 — Reversión
-- Devuelve portal.evento_ti a la definición de 013 (sin las columnas de
-- AbuseIPDB) y quita el registro de 014. No hay datos que perder: 014 solo
-- cambia una vista. Aborta si hay migraciones posteriores registradas.
-- El portal sigue funcionando con la vista de 013 (las columnas nuevas
-- simplemente no se muestran).
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '014') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 014 registradas';
    END IF;
END $$;

-- CREATE OR REPLACE no puede quitar columnas: se vuelve a crear con la definición de 013
DROP VIEW IF EXISTS portal.evento_ti;
CREATE VIEW portal.evento_ti AS
SELECT se.id                                          AS evento,
       r.record ->> 'provider'                        AS proveedor,
       r.record ->> 'verdict'                         AS veredicto,
       r.record ->> 'provider_score'                  AS puntuacion,
       r.record -> 'metadata' ->> 'ioc_type'          AS tipo_ioc,
       r.record -> 'metadata' ->> 'port'              AS puerto_ioc,
       t.threat_type                                  AS tipo_amenaza,
       t.malware,
       t.confianza,
       t.consultado
FROM public.security_events se
CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(se.extensions #> '{threat_intelligence,records}') = 'array'
                                             THEN se.extensions #> '{threat_intelligence,records}' ELSE '[]'::jsonb END) r(record)
LEFT JOIN LATERAL (
    SELECT coalesce(x.metadata ->> 'threat_type', x.raw_response #>> '{data,0,threat_type}', x.raw_response ->> 'threat_type') AS threat_type,
           coalesce(x.metadata ->> 'malware', x.raw_response #>> '{data,0,malware_printable}', x.raw_response ->> 'malware_printable') AS malware,
           coalesce(x.metadata ->> 'confidence_level', x.raw_response #>> '{data,0,confidence_level}', x.raw_response ->> 'confidence_level') AS confianza,
           x.queried_at AS consultado
    FROM public.threat_intelligence x
    WHERE x.provider = r.record ->> 'provider'
      AND x.indicator_value IN (host(se.dst_ip), host(se.dst_ip) || ':' || se.dst_port::text)
    ORDER BY x.queried_at DESC LIMIT 1
) t ON true;
COMMENT ON VIEW portal.evento_ti IS 'Registros de TI de cada evento (proveedor, veredicto) con tipo de amenaza y malware de la respuesta guardada del proveedor.';
GRANT SELECT ON portal.evento_ti TO pegaso_portal;

DELETE FROM public.pegaso_schema_migrations WHERE version = '014';

COMMIT;
