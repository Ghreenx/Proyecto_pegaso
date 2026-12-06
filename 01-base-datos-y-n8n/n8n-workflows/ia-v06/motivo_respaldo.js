// n8n Code node (cola v0.6): Groq falló (error HTTP, límite de uso, tiempo agotado) o su respuesta no pasó la
// validación. Guarda el motivo y el trabajo sigue con el modelo local (respaldo: el mismo camino que la v0.5).
const e = $input.first().json;
const err = e.error ?? e;
let reason = typeof err === 'string' ? err : (err.message ?? JSON.stringify(err));
if (typeof err === 'object' && err && typeof err.description === 'string' && err.description && !reason.includes(err.description)) {
  reason += ' — ' + err.description;
}
return [{ json: { fallback_reason: ('Groq: ' + reason).slice(0, 500) } }];
