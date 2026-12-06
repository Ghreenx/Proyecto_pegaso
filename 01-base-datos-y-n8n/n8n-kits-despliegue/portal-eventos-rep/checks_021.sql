-- Comprobaciones de 021 (reputacion_abuseipdb en portal.eventos) en producción. Solo lee; todo se DESHACE.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE n_rep bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '021') THEN
        RAISE EXCEPTION '021 no figura en pegaso_schema_migrations';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'portal.eventos'::regclass
                   AND attname = 'reputacion_abuseipdb' AND NOT attisdropped) THEN
        RAISE EXCEPTION 'portal.eventos no tiene la columna reputacion_abuseipdb';
    END IF;
    -- pegaso_portal lee portal.eventos pero NO las tablas internas
    IF NOT has_table_privilege('pegaso_portal', 'portal.eventos', 'SELECT')
       OR has_table_privilege('pegaso_portal', 'public.security_events', 'SELECT') THEN
        RAISE EXCEPTION 'permisos de pegaso_portal inesperados';
    END IF;
    SELECT count(*) INTO n_rep FROM portal.eventos
    WHERE reputacion_abuseipdb IS NOT NULL AND hora > now() - interval '7 days';
    RAISE NOTICE 'Reputación: % eventos con reputación de AbuseIPDB (últimos 7 días)', n_rep;
END $$;

SET LOCAL ROLE pegaso_portal;
DO $$
DECLARE ev bigint; rp numeric;
BEGIN
    SELECT evento, reputacion_abuseipdb INTO ev, rp FROM portal.eventos
    WHERE reputacion_abuseipdb IS NOT NULL AND hora > now() - interval '7 days'
    ORDER BY evento DESC LIMIT 1;
    IF rp IS NOT NULL AND (rp < 0 OR rp > 100) THEN
        RAISE EXCEPTION 'reputacion fuera de rango: %', rp;
    END IF;
    RAISE NOTICE 'OK: pruebas de 021 (pegaso_portal lee reputacion_abuseipdb; último evento con reputación %, valor %)',
        coalesce(ev::text, 'ninguno'), coalesce(rp::text, '-');
END $$;
RESET ROLE;
ROLLBACK;
