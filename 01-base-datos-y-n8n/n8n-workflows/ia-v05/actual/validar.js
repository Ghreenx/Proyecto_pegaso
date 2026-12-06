// n8n Code node: validates structure and ID membership, NOT factual correctness.
const context = $('Prepare AI Context').first().json;
const response = $input.first().json;
if (response.done !== true || response.done_reason === 'length') throw Error('Ollama no completó la respuesta.');
const raw = response.message?.content;
let analysis;
if (typeof raw === 'string') {
  let text = raw.trim();
  const fenced = text.match(/^```(?:json)?\s*\n([\s\S]*?)\n```$/i);
  if (fenced) text = fenced[1];
  try { analysis = JSON.parse(text); }
  catch { throw new Error('Salida inválida o incompleta: no es JSON. No aceptar la evaluación.'); }
} else {
  analysis = raw;
}
const fail = message => { throw new Error('Evaluación rechazada: ' + message); };
if (!analysis || typeof analysis !== 'object' || Array.isArray(analysis)) fail('se requiere un objeto.');
const keys = ['incident_id', 'summary', 'assessment', 'confidence', 'evidence_ids',
  'verification', 'recommended_actions', 'limitations'];
if (Object.keys(analysis).length !== keys.length || keys.some(k => !Object.hasOwn(analysis, k))) fail('claves incorrectas.');
if (analysis.incident_id !== context.episode.incident_id) fail('incident_id no corresponde al contexto.');
for (const key of ['summary', 'assessment']) {
  if (typeof analysis[key] !== 'string' || !analysis[key].trim()) fail(key + ' vacío o inválido.');
}
if (!['low', 'medium', 'high'].includes(analysis.confidence)) fail('confidence inválida.');
for (const [key, max] of [['verification', 3], ['recommended_actions', 2], ['limitations', 3]]) {
  if (!Array.isArray(analysis[key]) || analysis[key].length < 1 || analysis[key].length > max ||
      analysis[key].some(v => typeof v !== 'string' || !v.trim())) fail(key + ' inválido.');
}
const allowed = new Set(context.evidence.map(e => e.event_id));
const ids = analysis.evidence_ids;
if (!Array.isArray(ids) || !ids.length || ids.some(id => typeof id !== 'string' || !allowed.has(id))) fail('IDs ausentes o ajenos al contexto.');
if (new Set(ids).size !== ids.length) fail('IDs duplicados.');
const uncited = [...allowed].filter(id => !ids.includes(id));
const laboratory = [...new Set(context.evidence.filter(e =>
  e.episode_dataset_label === 'synthetic' || e.event_dataset_label === 'synthetic'
).map(e => e.event_id))];
// Narrow lexical guard, not a semantic truth detector. Flags require a human
// to examine the original sentence; quoted or hypothetical assertions can flag.
const prose = [analysis.summary, analysis.assessment, ...analysis.verification,
  ...analysis.recommended_actions, ...analysis.limitations];
const syntheticAssertion = /\b(?:son|es|eran|era|serian|seria)\s+(?:de\s+(?:origen|procedencia)\s+)?sintetic[oa]s?\b|\b(?:etiquetad[oa]s?|clasificad[oa]s?)\s+como\s+sintetic[oa]s?\b/;
const flagged = laboratory.length ? [] : prose.filter(sentence => {
  const normalized = sentence.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  // Simple explicit negations are not positive assertions. More complex
  // language is deliberately left to human review rather than declared true.
  const withoutNegations = normalized.replace(/\bno\s+(?:son|es|eran|era|serian|seria)\s+sintetic[oa]s?\b/g, '');
  return syntheticAssertion.test(withoutNegations);
});
const contentFlags = flagged.length ? [{
  code: 'possible_unsupported_synthetic_assertion',
  source: 'deterministic_lexical_check',
  excerpts: flagged,
  explanation: 'Se detectó una posible afirmación de procedencia sintética sin etiquetas que la respalden. Revisar y corregir; no inferir procedencia real.'
}] : [];
if(context.evidence.some(e=>e.source==='Isolation Forest'&&!ids.includes(e.event_id)))contentFlags.push({code:'behavior_evidence_not_cited',explanation:'Falta citar evidencia Behavior del caso.'});
return [{ json: {
  analysis,
  context: {incident_id:context.episode.incident_id, exercise_context:context.exercise_context,
    priority:context.priority, correlation:context.correlation},
  runtime: {model:response.model, total_seconds:response.total_duration == null ? null : response.total_duration/1e9,
    prompt_tokens:response.prompt_eval_count, generated_tokens:response.eval_count},
  validation: {
    version: 'pegaso-correlated-ai-validator-0.3-review',
    structure_valid: true, cited_ids_exist: true,
    factual_accuracy_verified: false,
    status: contentFlags.length ? 'needs_correction' : 'pending_human_review',
    human_review_required: true,
    content_flags: contentFlags,
    uncited_context_event_ids: uncited,
    laboratory_context_event_ids: laboratory,
    review_notes: [
      'Comprobar que las afirmaciones estén sustentadas por los eventos citados.',
      'Comprobar español, distinción de laboratorio, tiempos y proporcionalidad de recomendaciones.',
      'Los IDs no citados son una advertencia de cobertura, no prueba automática de error.'
    ]
  }
} }];
