-- =====================================================================
-- PEGASO 017 — Portal: lo que se sabe de cada IP (portal.ip_ti)
--
-- Requiere 016. Pedido y aprobado por Leonardo el 2026-10-17
-- (docs/fase5/portal-datos-ip.md): que el portal muestre los datos de las
-- IP ya consultadas también cuando son buenas (0 %) o tienen reportes
-- aislados (1–24 %), que no crean evento (A7) y por eso no salían.
--
-- Solo crea la vista portal.ip_ti: una fila por IP y fuente de TI, la de
-- threat_intelligence (UPSERT: una consulta, la más reciente, por IP y
-- fuente; el indicador tal cual, la IP y el puerto si el IOC lo lleva).
-- Para cualquier fuente: puntuación, veredicto, cuándo se
-- consultó, cuándo vence, si sigue vigente y su metadata (de ahí saca el
-- portal el motivo, como en 015). Para AbuseIPDB, además: tipo de uso, ISP,
-- dominio, país, lista blanca, Tor, reportes, usuarios que reportan, último
-- reporte, días consultados y hasta 3 nombres del equipo, con lectura
-- defensiva (un valor con otro formato queda en NULL).
-- NO incluye raw_response: los comentarios de los reportes (texto de
-- terceros) solo se ven en los eventos de 25 % o más (portal.evento_ti).
-- Lectura para pegaso_portal. No toca tablas, n8n, reglas ni datos.
-- Idempotente. Reversión: 017_rollback.sql (quita la vista).
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '016') THEN
        RAISE EXCEPTION '017 requiere la migración 016';
    END IF;
END $$;

CREATE OR REPLACE VIEW portal.ip_ti AS
SELECT ti.indicator_value                                       AS indicador,   -- tal cual (para buscar con el índice)
       -- La IP sin puerto: algunos registros antiguos guardan «IP:puerto» (como en 015)
       CASE WHEN ti.indicator_value ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{1,5}$'
            THEN split_part(ti.indicator_value, ':', 1) ELSE ti.indicator_value END AS ip,
       CASE WHEN ti.indicator_value ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{1,5}$'
            THEN split_part(ti.indicator_value, ':', 2)::integer
            WHEN jsonb_typeof(ti.metadata) = 'object' AND ti.metadata ->> 'port' ~ '^[0-9]{1,5}$'
            THEN (ti.metadata ->> 'port')::integer END        AS puerto_ioc,
       ti.provider                                              AS proveedor,
       ti.provider_score                                        AS puntuacion,
       ti.verdict                                               AS veredicto,
       ti.queried_at                                            AS consultado,
       ti.expires_at                                            AS vence,
       coalesce(ti.expires_at > now(), false)                   AS vigente,
       -- Solo AbuseIPDB (en los demás proveedores, NULL)
       a.tipo_uso,
       a.isp,
       a.dominio,
       a.pais,
       a.lista_blanca,
       a.tor,
       a.reportes,
       a.usuarios_reportan,
       a.ultimo_reporte,
       a.dias_reportes,
       a.nombres,
       -- Cualquier fuente: la metadata de la consulta (el portal saca el motivo con un adaptador por fuente)
       CASE WHEN jsonb_typeof(ti.metadata) = 'object' THEN ti.metadata END AS metadata
FROM public.threat_intelligence ti
LEFT JOIN LATERAL (
    -- Lectura defensiva, como en 014: un valor con otro formato queda en NULL en lugar de romper la vista.
    SELECT left(m ->> 'usage_type', 80)                                                                      AS tipo_uso,
           left(m ->> 'isp', 120)                                                                            AS isp,
           left(m ->> 'domain', 120)                                                                         AS dominio,
           CASE WHEN m ->> 'country_code' ~ '^[A-Za-z]{2}$' THEN upper(m ->> 'country_code') END             AS pais,
           CASE m ->> 'is_whitelisted' WHEN 'true' THEN true WHEN 'false' THEN false END                     AS lista_blanca,
           CASE m ->> 'is_tor' WHEN 'true' THEN true WHEN 'false' THEN false END                             AS tor,
           CASE WHEN m ->> 'total_reports' ~ '^[0-9]{1,9}$' THEN (m ->> 'total_reports')::integer END        AS reportes,
           CASE WHEN m ->> 'distinct_users' ~ '^[0-9]{1,9}$' THEN (m ->> 'distinct_users')::integer END      AS usuarios_reportan,
           CASE WHEN m ->> 'last_reported_at' ~ '^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])[T ]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
                THEN (m ->> 'last_reported_at')::timestamptz END                                                AS ultimo_reporte,
           CASE WHEN m ->> 'max_age_in_days' ~ '^[0-9]{1,3}$' THEN (m ->> 'max_age_in_days')::integer END    AS dias_reportes,
           CASE WHEN jsonb_typeof(m -> 'hostnames') = 'array'
                THEN ARRAY(SELECT left(h.valor, 120) FROM jsonb_array_elements_text(m -> 'hostnames') WITH ORDINALITY h(valor, n)
                           WHERE h.n <= 3 ORDER BY h.n) END                                                     AS nombres
    FROM (SELECT CASE WHEN jsonb_typeof(ti.metadata) = 'object' THEN ti.metadata ELSE '{}'::jsonb END AS m) md
    WHERE ti.provider = 'AbuseIPDB'
) a ON true
WHERE ti.indicator_type = 'ip';
COMMENT ON VIEW portal.ip_ti IS
    'Lo que se sabe de cada IP: una fila por IP y fuente de TI (la consulta más reciente de threat_intelligence), también las IP '
    'buenas (0 %) y con reportes aislados (1–24 %), que no crean evento. Para cualquier fuente: puntuación, veredicto, cuándo se '
    'consultó, cuándo vence, si sigue vigente y su metadata (motivo). Para AbuseIPDB: tipo de uso, ISP, dominio, país, lista blanca, '
    'Tor, reportes, usuarios que reportan, último reporte, días consultados y hasta 3 nombres. Sin raw_response: los comentarios de '
    'los reportes solo se ven en los eventos (portal.evento_ti). Desde 017.';

GRANT SELECT ON portal.ip_ti TO pegaso_portal;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('017', 'Portal: lo que se sabe de cada IP (vista portal.ip_ti), también las IP buenas y con reportes aislados')
ON CONFLICT (version) DO NOTHING;

COMMIT;
