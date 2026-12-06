// n8n Code node (cola v0.6): arma el error que guarda "Guardar error". Si antes falló Groq, añade su motivo
// con palabras neutras, para que "Guardar error" decida el reintento solo por el último fallo (el del modelo local
// o el del contexto), igual que en la v0.5.
const e = $input.first().json;
const err = e.error ?? e;
const last = typeof err === 'string' ? err : (err.message ?? JSON.stringify(err));
let groq = null;
try { groq = $('Motivo del respaldo').first().json.fallback_reason; } catch { groq = null; }
const neutral = s => s.replace(/Evaluaci.n rechazada/gi, 'rechazo de la validación').replace(/Salida inv.lida/gi, 'salida no válida')
  .replace(/no complet. la respuesta/gi, 'respuesta incompleta').replace(/Contexto/gi, 'datos');
return [{ json: { error: groq ? last + ' [antes, ' + neutral(groq) + ']' : last } }];
