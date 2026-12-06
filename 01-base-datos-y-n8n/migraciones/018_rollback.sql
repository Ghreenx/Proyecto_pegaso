-- =====================================================================
-- PEGASO 018 — Reversión
-- Quita la vista portal.evento_anomalia y el registro de 018. No hay datos
-- que perder: 018 solo crea una vista. Aborta si hay migraciones posteriores
-- registradas. El portal sin 018 sigue funcionando: no muestra el recuadro
-- «Por qué se marcó como anómala».
-- =====================================================================
BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '018') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 018 registradas';
    END IF;
END $$;

DROP VIEW IF EXISTS portal.evento_anomalia;
DELETE FROM public.pegaso_schema_migrations WHERE version = '018';

COMMIT;
