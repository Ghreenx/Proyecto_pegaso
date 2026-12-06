-- =====================================================================
-- PEGASO 017 — Reversión
-- Quita la vista portal.ip_ti y el registro de 017. No hay datos que
-- perder: 017 solo crea una vista. Aborta si hay migraciones posteriores
-- registradas. El portal sin 017 sigue funcionando: no muestra el recuadro
-- «Lo que se sabe de las IP» ni las etiquetas.
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '017') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 017 registradas';
    END IF;
END $$;

DROP VIEW IF EXISTS portal.ip_ti;
DELETE FROM public.pegaso_schema_migrations WHERE version = '017';

COMMIT;
