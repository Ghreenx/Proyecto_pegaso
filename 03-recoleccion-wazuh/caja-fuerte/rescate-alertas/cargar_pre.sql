-- Rescate Discovery, paso 3: recepción del resultado del escaneo.
-- Se usa dentro de una transacción que abre cargar_rescate.sh.
-- Tras este COPY, el script envía las líneas JSON del escaneo y la marca de fin.
SET client_encoding = 'UTF8';
SET LOCAL lock_timeout = '5s';
CREATE TEMP TABLE rescate (doc jsonb NOT NULL) ON COMMIT DROP;
COPY rescate (doc) FROM STDIN WITH (FORMAT csv, QUOTE E'\x01', DELIMITER E'\x02');
