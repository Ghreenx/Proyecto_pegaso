#!/usr/bin/env python3
"""Genera ollama_body.txt (cuerpo del nodo "Consultar Ollama local" de la cola v0.5) a partir del
cuerpo publicado de la v0.4 (actual/ollama_body.txt), con cambios mínimos y revisables.
Uso: python3 n8n/workflows/ia-v05/armar_prompt.py"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(HERE, "actual", "ollama_body.txt"), encoding="utf-8").read().replace("\r\n", "\n")
rep = [
    # Clave nueva: explicación de la prioridad decidida por las reglas
    ('        "summary: texto de máximo 45 palabras.",\n        "assessment: texto de máximo 50 palabras.",\n',
     '        "summary: texto de máximo 45 palabras.",\n        "assessment: texto de máximo 50 palabras.",\n'
     '        "priority_explanation: máximo 50 palabras. Explica la prioridad recibida (priority.priority) usando solo las reglas de priority.rules y su descripción; menciona ese nivel tal cual.",\n'),
    # Los IDs pueden venir también del contexto relacionado
    ('        "evidence_ids: lista de event_id existentes expresados como cadenas. Incluye Behavior, Scan y TI cuando los utilices.",\n',
     '        "evidence_ids: lista de event_id existentes (de evidence o context_evidence) expresados como cadenas. Cita al menos una evidencia del nivel más alto.",\n'),
    # Contexto operativo leído de la base (sustituye a exercise_context)
    ('        "Si exercise_context indica ejercicio autorizado, reconócelo. No conviertas el tráfico observado ni los IOC en sintéticos.",\n',
     '        "operational_context contiene la etiqueta del episodio y la última conclusión del analista; si indica actividad autorizada, reconócelo. No conviertas el tráfico observado ni los IOC en sintéticos.",\n'
     '        "evidence_summary indica cuántas evidencias existen y cuántas se muestran; no afirmes nada sobre las no mostradas.",\n'),
    # La prioridad ya no es provisional: la calculan las reglas v1 y la IA solo la explica
    ('        "CRITERIO:",\n        "Conserva la prioridad provisional y sus límites; no la recalcules.",\n',
     '        "PRIORIDAD:",\n'
     '        "La prioridad (priority.priority) la calcularon reglas deterministas versionadas (política v1). No la cambies ni la recalcules.",\n'
     '        "Explícala únicamente con las reglas de priority.rules, escribiendo la palabra regla antes de cada código. No inventes reglas ni razones.",\n'
     '        "Puedes citar el nivel de cada regla, pero nunca presentes otro nivel como la prioridad del episodio.",\n'
     '        "priority.level_meaning describe ese nivel. Ninguna prioridad equivale a incidente confirmado.",\n'
     '        "",\n'
     '        "CRITERIO:",\n'),
]
for a, b in rep:
    assert src.count(a) == 1, a[:70]
    src = src.replace(a, b)
dst = os.path.join(HERE, "ollama_body.txt")
open(dst, "w", encoding="utf-8", newline="\n").write(src)
print("generado", dst)
