// n8n Code node (cola v0.5): valida estructura, IDs y coherencia con la prioridad determinista.
// NO verifica la verdad de las afirmaciones: la evaluación siempre requiere revisión humana.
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
const keys = ['incident_id', 'summary', 'assessment', 'priority_explanation', 'confidence', 'evidence_ids',
  'verification', 'recommended_actions', 'limitations', 'casos_citados'];
if (Object.keys(analysis).length !== keys.length || keys.some(k => !Object.hasOwn(analysis, k))) fail('claves incorrectas.');
if (analysis.incident_id !== context.episode.incident_id) fail('incident_id no corresponde al contexto.');
for (const key of ['summary', 'assessment', 'priority_explanation']) {
  if (typeof analysis[key] !== 'string' || !analysis[key].trim()) fail(key + ' vacío o inválido.');
}
if (!['low', 'medium', 'high'].includes(analysis.confidence)) fail('confidence inválida.');
for (const [key, max] of [['verification', 3], ['recommended_actions', 2], ['limitations', 3]]) {
  if (!Array.isArray(analysis[key]) || analysis[key].length < 1 || analysis[key].length > max ||
      analysis[key].some(v => typeof v !== 'string' || !v.trim())) fail(key + ' inválido.');
}
const allEvidence = [...(context.evidence ?? []), ...(context.context_evidence ?? [])];
const allowed = new Set(allEvidence.map(e => String(e.event_id)));
// Los IDs se comparan por VALOR: un modelo pequeño puede emitir el event_id como número
// (552382) en vez de cadena ("552382"); se acepta si coincide con un event_id del contexto.
// Sigue rechazando IDs ausentes o ajenos al contexto (y objetos u otros tipos).
let ids = Array.isArray(analysis.evidence_ids)
  ? analysis.evidence_ids.map(id => (typeof id === 'number' || typeof id === 'string') ? String(id) : id)
  : analysis.evidence_ids;
if (!Array.isArray(ids) || !ids.length || ids.some(id => typeof id !== 'string' || !allowed.has(id))) fail('IDs ausentes o ajenos al contexto.');
// Un modelo pequeño a veces repite la misma evidencia; repetir una cita NO es un error: se quitan los
// duplicados (conservando el orden) en vez de rechazar el análisis. Antes esto lanzaba 'IDs duplicados'.
ids = [...new Set(ids)];
analysis.evidence_ids = ids;
// CBR: casos_citados debe ser un subconjunto de similar_cases del contexto (vacío si no hubo casos).
const allowedCases = new Set((context.similar_cases ?? []).map(k => k.case_incident_id));
const citedNums = (Array.isArray(analysis.casos_citados) ? analysis.casos_citados : null);
if (citedNums === null) fail('casos_citados debe ser una lista.');
const citedCases = [...new Set(citedNums.map(x => Number(x)))];
if (citedCases.some(n => !Number.isInteger(n) || !allowedCases.has(n))) fail('casos_citados cita un caso que no está en similar_cases.');
// Igual que con evidence_ids: repetir un caso no es un error; se quitan duplicados en vez de rechazar.
analysis.casos_citados = citedCases;
const prose = [analysis.summary, analysis.assessment, analysis.priority_explanation, ...analysis.verification,
  ...analysis.recommended_actions, ...analysis.limitations];

// Coherencia con la prioridad decidida por las reglas: la IA la explica, no la cambia ni inventa reglas.
const given = String(context.priority?.priority ?? '');
const rules = context.priority?.rules ?? [];
// Al explicar puede citar el nivel de cada regla del contexto (p. ej. A1 habla de "evidencia de nivel P3"
// en un episodio P4); cualquier otro nivel, o presentar otro nivel como la prioridad del episodio, se rechaza.
const citableLevels = new Set([given, ...rules.flatMap(r => [r.level, ...(String(r.description ?? '').match(/\bP[0-4]\b/g) ?? [])])]);
const mentionedLevels = [...new Set(prose.flatMap(s => s.match(/\bP[0-4]\b/g) ?? []))];
const otherLevels = mentionedLevels.filter(p => !citableLevels.has(p));
if (otherLevels.length) fail('menciona un nivel que no es el calculado ni el de sus reglas (' + otherLevels.join(', ') + '; prioridad ' + given + ').');
// "de" no cuenta como afirmación: "A1 eleva el episodio de P3 a P4" es una explicación válida.
const claim = /\b(?:prioridad|episodio)\s+(?:(?:es|era|ser[ií]a|queda|quedar[ií]a|pasa\s+a|sube\s+a|baja\s+a|debe\s+ser|deber[ií]a\s+ser|del\s+episodio|calculada|asignada|final|real)\s+)*(P[0-4])\b/gi;
const claimedLevels = [...new Set(prose.flatMap(s => [...s.matchAll(claim)].map(m => m[1].toUpperCase())))].filter(p => p !== given);
if (claimedLevels.length) fail('presenta como prioridad un nivel distinto del calculado (' + claimedLevels.join(', ') + ' en lugar de ' + given + ').');
if (!analysis.priority_explanation.includes(given)) fail('priority_explanation no indica la prioridad calculada (' + given + ').');
const contextRules = new Set(rules.map(r => r.rule));
const ruleToken = /\b(B1|I[1-9]|T[1-6]|F9|E[0-3]|A[01]|X1)\b/g;
// C1 y C2 también significan "comando y control" (firmas, IOC): solo cuentan como regla tras "regla(s)".
const ruleList = /\b[Rr]eglas?\s+((?:[A-Z][0-9]\b[\s,y\/e]*)+)/g;
const mentionedRules = [...new Set(prose.flatMap(s => [...(s.match(ruleToken) ?? []),
  ...[...s.matchAll(ruleList)].flatMap(m => m[1].match(/\bC[12]\b/g) ?? [])]))];
const unknownRules = mentionedRules.filter(r => !contextRules.has(r));
if (unknownRules.length) fail('cita reglas que no están en el contexto (' + unknownRules.join(', ') + ').');

const uncited = [...allowed].filter(id => !ids.includes(id));
const laboratory = [...new Set(allEvidence.filter(e =>
  e.episode_dataset_label === 'synthetic' || e.event_dataset_label === 'synthetic'
).map(e => e.event_id))];
// Narrow lexical guard, not a semantic truth detector. Flags require a human
// to examine the original sentence; quoted or hypothetical assertions can flag.
const syntheticAssertion = /\b(?:son|es|eran|era|serian|seria)\s+(?:de\s+(?:origen|procedencia)\s+)?sintetic[oa]s?\b|\b(?:etiquetad[oa]s?|clasificad[oa]s?)\s+como\s+sintetic[oa]s?\b/;
const flagged = laboratory.length ? [] : prose.filter(sentence => {
  const normalized = sentence.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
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
// PF-20 (proporcionalidad): la contención solo es proporcional en P3-P4. En el carril local (P0-P1) se marca como aviso.
const sinTildes = s => s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
const contencion = /\b(aislar|aislamiento|aisl[ae]n?|bloquear|bloqueo|bloquee\w*|deshabilitar|desactivar|cuarentena|desconectar|desconexion|apagar|suspender|contener|contencion)\b/;
if (!['P3', 'P4'].includes(given)) {
  const desproporcionadas = (analysis.recommended_actions ?? []).filter(a => contencion.test(sinTildes(a)));
  if (desproporcionadas.length) contentFlags.push({code: 'accion_desproporcionada', excerpts: desproporcionadas,
    explanation: 'Propone contención en prioridad ' + given + '. La contención (aislar, bloquear, deshabilitar cuentas) solo es proporcional en P3-P4 o con indicios de compromiso; en P0-P1 conviene verificar, vigilar y preservar evidencia.'});
}
// PF-19 (calidad factual): IP y puertos citados que no aparecen en el contexto del episodio.
const contextText = JSON.stringify(context);
const citedIps = [...new Set(prose.flatMap(s => s.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? []))];
const foreignIps = citedIps.filter(ip => !contextText.includes('"' + ip + '"') && !contextText.includes(ip + ':') && !contextText.includes(ip + '/'));
if (foreignIps.length) contentFlags.push({code: 'ip_not_in_context', excerpts: foreignIps,
  explanation: 'La IA menciona direcciones IP que no están en el contexto del episodio. Comprobar que no sean inventadas.'});
const citedPorts = [...new Set(prose.flatMap(s => [...s.matchAll(/\bpuertos?\s+(\d{1,5})\b/gi)].map(m => m[1])))];
const foreignPorts = citedPorts.filter(p => !contextText.includes(':' + p) && !new RegExp('\\b' + p + '\\b').test(contextText));
if (foreignPorts.length) contentFlags.push({code: 'puerto_no_en_contexto', excerpts: foreignPorts,
  explanation: 'La IA menciona puertos que no están en el contexto del episodio. Comprobar que no sean inventados.'});
// v0.5: el contexto trae hasta 30 evidencias; basta con citar al menos una anomalía Behavior.
const behavior = (context.evidence ?? []).filter(e => e.source === 'Isolation Forest').map(e => String(e.event_id));
if (behavior.length && !behavior.some(id => ids.includes(id))) {
  contentFlags.push({code: 'behavior_evidence_not_cited', explanation: 'No se cita ninguna evidencia Behavior del caso.'});
}
// La evidencia de nivel más alto es la que determina la prioridad (A1 eleva un P3 a P4 a nivel de episodio).
const topLevel = ['P4', 'P3', 'P2', 'P1', 'P0'].find(p => (context.evidence ?? []).some(e => e.level === p));
const highest = (context.evidence ?? []).filter(e => e.level === topLevel).map(e => String(e.event_id));
if (highest.length && !highest.some(id => ids.includes(id))) {
  contentFlags.push({code: 'priority_evidence_not_cited',
    explanation: 'No se cita ninguna evidencia del nivel más alto de la evidencia (' + topLevel + '), que determina la prioridad ' + given + '.'});
}
return [{ json: {
  analysis,
  context: {incident_id: context.episode.incident_id, priority: context.priority,
    operational_context: context.operational_context, evidence_summary: context.evidence_summary},
  runtime: {model: response.model, total_seconds: response.total_duration == null ? null : response.total_duration / 1e9,
    prompt_tokens: response.prompt_eval_count, generated_tokens: response.eval_count},
  validation: {
    version: 'pegaso-correlated-ai-validator-0.5',
    structure_valid: true, cited_ids_exist: true, priority_consistent: true,
    factual_accuracy_verified: false,
    status: contentFlags.length ? 'needs_correction' : 'pending_human_review',
    human_review_required: true,
    content_flags: contentFlags,
    uncited_context_event_ids: uncited,
    laboratory_context_event_ids: laboratory,
    review_notes: [
      'Comprobar que las afirmaciones estén sustentadas por los eventos citados.',
      'Comprobar que la explicación de la prioridad use solo las reglas del contexto.',
      'Los IDs no citados son una advertencia de cobertura, no prueba automática de error.'
    ]
  }
} }];
