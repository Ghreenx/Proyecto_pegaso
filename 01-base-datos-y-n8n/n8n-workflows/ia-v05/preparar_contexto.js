// n8n Code node (cola v0.5): carga el contexto congelado del trabajo. No vuelve a consultar ni cambia
// las evidencias durante el análisis.
const j = $input.first().json;
const c = j.context_payload;
if (!c?.episode || Number(j.incident_id) !== c.episode.incident_id) throw Error('Contexto de trabajo inconsistente');
if (!['pegaso-ai-0.5', 'pegaso-ai-0.6'].includes(c.context_version) || !['P0', 'P1', 'P2', 'P3', 'P4'].includes(c.priority?.priority) || !Array.isArray(c.priority?.rules)) {
  throw Error('Contexto de trabajo inconsistente: falta la prioridad v1');
}
if (JSON.stringify(c).length > 16000) throw Error('Contexto excede el límite');
return [{ json: c }];
