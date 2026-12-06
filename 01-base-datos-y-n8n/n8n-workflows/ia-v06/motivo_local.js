// n8n Code node (cola v0.6): el episodio es de prioridad baja (P1 o P0). Por diseño se analiza con el
// modelo local (Ollama), SIN usar Groq, para reservar el cupo de la nube a lo importante (P2+).
// No es un respaldo por fallo: es la ruta prevista para lo leve. El cuerpo de Ollama lee el contexto de
// "Prepare AI Context"; aquí solo se deja anotado el motivo para el portal y la comparación de modelos.
const c = $input.first().json;
const p = c?.priority?.priority ?? '';
return [{ json: { local_reason: 'Prioridad baja (' + p + '): análisis con el modelo local; no se usa Groq.' } }];
