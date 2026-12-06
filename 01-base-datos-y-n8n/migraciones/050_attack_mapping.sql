-- =====================================================================
-- PEGASO 050 — Mapa determinista PEGASO -> MITRE ATT&CK (técnica + mitigación)
--
-- Enfoque HÍBRIDO aprobado (2026-11-30): el código ATT&CK NO lo adivina la IA;
-- se deriva de forma DETERMINISTA de las reglas de prioridad v1 que porta cada
-- episodio (R1, R2, B1, V1, H1, I*, T*). La IA solo lo EXPLICA (fase aparte).
-- Así TODOS los episodios con una regla "de ataque" obtienen técnica + mitigación,
-- fundamentadas; los que no, quedan "sin técnica determinada" (no se inventa).
--
-- Fuente de verdad: la columna reasons de priority_current_v1 (snapshot guardado),
-- que lista las reglas aplicadas por episodio. Precedencia futura (firma/categoría
-- concreta > regla) se añadirá como refinamiento; esta v1 mapea por REGLA.
--
-- ADITIVA y reversible (050_rollback.sql). No toca prioridad, correlación ni IA.
-- Ejecutar con: psql -v ON_ERROR_STOP=1 -f 050_attack_mapping.sql
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '013') THEN
        RAISE EXCEPTION '050 requiere la migración 013 (esquema portal)';
    END IF;
END $$;

-- ---------------------------------------------------------------------
-- 1. Catálogo de mapeo regla de prioridad -> técnica ATT&CK + mitigación
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.attack_technique_map (
    rule_id         text PRIMARY KEY,   -- regla de prioridad v1 que porta la semántica del ataque
    technique_id    text NOT NULL,      -- id ATT&CK (p. ej. T1110)
    technique_name  text NOT NULL,
    tactic          text NOT NULL,      -- táctica ATT&CK (nombre + TA)
    mitigation_id   text,               -- id de mitigación ATT&CK (p. ej. M1032); NULL si no aplica bien
    mitigation_name text,
    nota            text NOT NULL        -- base del mapeo (para explicarlo y marcar hipótesis)
);

COMMENT ON TABLE public.attack_technique_map IS
    'Mapeo determinista de cada regla de prioridad v1 a una técnica MITRE ATT&CK y su mitigación recomendada. La técnica es una hipótesis fundamentada en la detección, no una conclusión; la IA la explica.';

INSERT INTO public.attack_technique_map
    (rule_id, technique_id, technique_name, tactic, mitigation_id, mitigation_name, nota) VALUES
 ('R1', 'T1046', 'Network Service Discovery', 'Discovery (TA0007)', 'M1030', 'Segmentación de red',
        'Reconocimiento/escaneo de puertos. El reconocimiento apenas se previene; se detecta y se segmenta la red.'),
 ('R2', 'T1110', 'Brute Force', 'Credential Access (TA0006)', 'M1032', 'Autenticación multifactor',
        'Fuerza bruta de credenciales (SSH): muchos intentos en poco tiempo.'),
 ('H1', 'T1110', 'Brute Force', 'Credential Access (TA0006)', 'M1032', 'Autenticación multifactor',
        'Fallos de autenticación reiterados del host (SSH, Wazuh): confirma la fuerza bruta.'),
 ('B1', 'T1046', 'Network Service Discovery', 'Discovery (TA0007)', 'M1030', 'Segmentación de red',
        'Anomalía de comportamiento (Isolation Forest): patrón compatible con barrido/descubrimiento. Hipótesis.'),
 ('V1', 'T1105', 'Ingress Tool Transfer', 'Command and Control (TA0011)', 'M1049', 'Antivirus/Antimalware',
        'Malware detectado y bloqueado por el antivirus de FortiGate (p. ej. descarga de binario).'),
 ('I1', 'T1071', 'Application Layer Protocol', 'Command and Control (TA0011)', 'M1031', 'Prevención de intrusiones (IPS)',
        'Alerta IDS de actividad maliciosa conocida (malware/C2). Técnica general; la firma concreta puede indicar otra (p. ej. T1190 en exploits web).'),
 ('I2', 'T1071', 'Application Layer Protocol', 'Command and Control (TA0011)', 'M1031', 'Prevención de intrusiones (IPS)',
        'Alerta IDS específica (severidad/confianza media-alta). Técnica general según la firma.'),
 ('I3', 'T1071', 'Application Layer Protocol', 'Command and Control (TA0011)', 'M1031', 'Prevención de intrusiones (IPS)',
        'Alerta IDS heurística (p. ej. DNS a dominio sospechoso). Técnica general; si es DNS, equivale a T1071.004.'),
 ('I4', 'T1071', 'Application Layer Protocol', 'Command and Control (TA0011)', 'M1031', 'Prevención de intrusiones (IPS)',
        'Alerta IDS informativa. Técnica general según la firma.'),
 ('I5', 'T1071', 'Application Layer Protocol', 'Command and Control (TA0011)', 'M1031', 'Prevención de intrusiones (IPS)',
        'Alerta IDS informativa. Técnica general según la firma.'),
 ('T1', 'T1071', 'Application Layer Protocol', 'Command and Control (TA0011)', 'M1031', 'Prevención de intrusiones (IPS)',
        'Inteligencia de amenazas: IP/dominio de mala reputación (posible C2). Técnica general según el indicador.'),
 ('T2', 'T1071', 'Application Layer Protocol', 'Command and Control (TA0011)', 'M1031', 'Prevención de intrusiones (IPS)',
        'Inteligencia de amenazas (reputación). Técnica general según el indicador.'),
 ('T3', 'T1071', 'Application Layer Protocol', 'Command and Control (TA0011)', 'M1031', 'Prevención de intrusiones (IPS)',
        'Inteligencia de amenazas (reputación). Técnica general según el indicador.'),
 ('T4', 'T1071', 'Application Layer Protocol', 'Command and Control (TA0011)', 'M1031', 'Prevención de intrusiones (IPS)',
        'Inteligencia de amenazas (reputación). Técnica general según el indicador.'),
 ('T5', 'T1071', 'Application Layer Protocol', 'Command and Control (TA0011)', 'M1031', 'Prevención de intrusiones (IPS)',
        'Inteligencia de amenazas (reputación). Técnica general según el indicador.'),
 ('T6', 'T1071', 'Application Layer Protocol', 'Command and Control (TA0011)', 'M1031', 'Prevención de intrusiones (IPS)',
        'Inteligencia de amenazas (reputación). Técnica general según el indicador.')
ON CONFLICT (rule_id) DO NOTHING;

-- ---------------------------------------------------------------------
-- 2. Técnica(s) + mitigación(es) por episodio, desde sus reglas guardadas
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW portal.episodio_attack AS
SELECT c.incident_id AS episodio,
       jsonb_agg(DISTINCT jsonb_build_object(
           'technique_id',    m.technique_id,
           'technique_name',  m.technique_name,
           'tactic',          m.tactic,
           'mitigation_id',   m.mitigation_id,
           'mitigation_name', m.mitigation_name,
           'nota',            m.nota,
           'por_regla',       m.rule_id
       )) AS tecnicas
FROM public.priority_current_v1 c
CROSS JOIN LATERAL jsonb_array_elements(c.reasons) AS r
JOIN public.attack_technique_map m ON m.rule_id = (r ->> 'rule')
GROUP BY c.incident_id;

COMMENT ON VIEW portal.episodio_attack IS
    'Técnicas MITRE ATT&CK y mitigaciones de cada episodio, derivadas de forma determinista de sus reglas de prioridad (attack_technique_map). Un episodio sin reglas de ataque no aparece (sin técnica determinada).';

-- ---------------------------------------------------------------------
-- 3. Permisos
-- ---------------------------------------------------------------------
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_portal') THEN
        GRANT SELECT ON public.attack_technique_map TO pegaso_portal;
        GRANT SELECT ON portal.episodio_attack TO pegaso_portal;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_reader') THEN
        GRANT SELECT ON public.attack_technique_map TO pegaso_reader;
        GRANT SELECT ON portal.episodio_attack TO pegaso_reader;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_app') THEN
        GRANT SELECT ON public.attack_technique_map TO pegaso_app;
        GRANT SELECT ON portal.episodio_attack TO pegaso_app;
    END IF;
END $$;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('050', 'Mapa determinista de reglas de prioridad a MITRE ATT&CK (técnica + mitigación) y vista portal.episodio_attack por episodio. Enfoque híbrido: la IA solo lo explica.')
ON CONFLICT (version) DO NOTHING;

COMMIT;
