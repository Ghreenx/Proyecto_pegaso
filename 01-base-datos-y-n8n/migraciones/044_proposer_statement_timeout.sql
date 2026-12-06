-- =====================================================================
-- PEGASO 044 — Blindaje del proponedor de relaciones: statement_timeout
--
-- Requiere 043. ADITIVA y reversible. NO cambia la lógica; solo pone un LÍMITE de tiempo a la función
-- de ventana del proponedor para que una corrida nunca se dispare indefinidamente. Motivo: el nodo
-- programado la ejecuta cada 5 min; si una corrida tardara más que el intervalo, se apilarían y se
-- bloquearían entre sí (contención en incident_relations), saturando la base. Con el límite, cualquier
-- corrida excesiva se CANCELA sola (rollback) antes de apilarse. La ventana corta (30 min) la hace
-- rápida; esto es solo el cinturón de seguridad.
--
-- Idempotente. Reversión: 044_rollback.sql (quita el límite).
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '043') THEN
        RAISE EXCEPTION '044 requiere la migración 043';
    END IF;
END $$;

ALTER FUNCTION public.pegaso_propose_relations_window_v1(timestamptz, timestamptz) SET statement_timeout = '90s';

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('044', 'Blindaje del proponedor de ventana: statement_timeout=90s para que una corrida no se apile ni sature (el nodo programado corre cada 5 min con ventana de 30 min).')
ON CONFLICT (version) DO NOTHING;

COMMIT;
