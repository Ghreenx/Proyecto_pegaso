// n8n Code node (cola v0.6): el análisis lo hizo el modelo local y lo validó el validador v0.5.
// Dos rutas llegan aquí: "respaldo" (Groq falló o no validó) y "local_baja_prioridad" (P1/P0 van
// directo al modelo local por diseño, sin usar Groq). Anota quién lo hizo y por qué, para el portal
// y para comparar los dos modelos.
const r = $input.first().json;
let reason = null;
let ruta = 'respaldo';
try { reason = $('Motivo del respaldo').first().json.fallback_reason; } catch { reason = null; }
if (reason == null) {
  try { reason = $('Motivo local').first().json.local_reason; ruta = 'local_baja_prioridad'; } catch { /* sin motivo */ }
}
const runtime = { ...r.runtime, provider: 'ollama-local', output_schema: 'pegaso-ai-0.5', ruta, fallback_reason: reason };
const validation = { ...r.validation,
  ejecucion: { proveedor: 'ollama-local', modelo: runtime.model ?? null, formato: 'pegaso-ai-0.5', ruta, motivo_respaldo: reason } };
return [{ json: { ...r, runtime, validation } }];
