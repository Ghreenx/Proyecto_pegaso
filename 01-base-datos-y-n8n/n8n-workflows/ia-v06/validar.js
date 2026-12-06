// n8n Code node (cola v0.6, respuesta de Groq): valida estructura, IDs y coherencia con la prioridad
// determinista, con las mismas reglas que la v0.5 y el formato nuevo (más completo, para el analista).
// NO verifica la verdad de las afirmaciones: la evaluación siempre requiere revisión humana.
// Si lanza un error, el trabajo pasa al modelo local (respaldo v0.5) con este motivo.
const context = $('Prepare AI Context').first().json;
const response = $input.first().json;
const choice = response.choices?.[0];
if (!choice) throw Error('Salida inválida o incompleta: Groq no devolvió ninguna respuesta. No aceptar la evaluación.');
if (choice.finish_reason !== 'stop') throw Error('Groq no completó la respuesta (' + choice.finish_reason + ').');
const raw = choice.message?.content;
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
const isText = v => typeof v === 'string' && v.trim().length > 0;
const words = s => s.trim().split(/\s+/).length;
if (!analysis || typeof analysis !== 'object' || Array.isArray(analysis)) fail('se requiere un objeto.');
const keys = ['incident_id', 'resumen', 'cronologia', 'por_que_esta_prioridad', 'hipotesis', 'que_revisar',
  'acciones_recomendadas', 'tecnica_attack', 'falta_informacion', 'confianza', 'evidence_ids', 'casos_citados'];
if (Object.keys(analysis).length !== keys.length || keys.some(k => !Object.hasOwn(analysis, k))) fail('claves incorrectas.');
if (analysis.incident_id !== context.episode.incident_id) fail('incident_id no corresponde al contexto.');
for (const key of ['resumen', 'por_que_esta_prioridad']) if (!isText(analysis[key])) fail(key + ' vacío o inválido.');
if (typeof analysis.tecnica_attack !== 'string') fail('tecnica_attack debe ser texto (cadena vacía si el episodio no trae una regla con técnica).');
if (!['baja', 'media', 'alta'].includes(analysis.confianza)) fail('confianza inválida.');
const list = (key, min, max) => {
  const v = analysis[key];
  if (!Array.isArray(v) || v.length < min || v.length > max) fail(key + ' debe tener entre ' + min + ' y ' + max + ' elementos.');
  return v;
};
const exact = (obj, ks, what) => {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj) || Object.keys(obj).length !== ks.length || ks.some(k => !Object.hasOwn(obj, k))) fail(what + ' con claves incorrectas.');
};
const timeline = list('cronologia', 1, 6);
timeline.forEach(h => { exact(h, ['hora', 'hecho'], 'cronologia'); if (!isText(h.hora) || !isText(h.hecho)) fail('cronologia con hora o hecho vacío.'); });
const hypotheses = list('hipotesis', 2, 2);
hypotheses.forEach(h => {
  exact(h, ['tipo', 'explicacion', 'a_favor', 'en_contra'], 'hipotesis');
  if (!isText(h.explicacion) || !Array.isArray(h.a_favor) || !Array.isArray(h.en_contra)) fail('hipotesis incompleta.');
});
if (hypotheses.map(h => h.tipo).sort().join() !== 'benigna,maliciosa') fail('hipotesis debe tener una benigna y una maliciosa.');
const WHERE = ['portal_descubrir', 'portal_episodio', 'fortigate', 'equipo', 'wazuh', 'inteligencia_amenazas', 'otro'];
const checks = list('que_revisar', 2, 5);
checks.forEach(c => { exact(c, ['donde', 'que'], 'que_revisar'); if (!WHERE.includes(c.donde) || !isText(c.que)) fail('que_revisar inválido.'); });
const actions = list('acciones_recomendadas', 2, 5);
const missing = list('falta_informacion', 1, 4);
if ([...actions, ...missing].some(v => !isText(v))) fail('acciones_recomendadas o falta_informacion con textos vacíos.');
// tecnica_attack: la técnica MITRE es determinista (migración 050). La IA NO la elige, solo la EXPLICA en texto, anclada a
// las reglas del episodio; por eso aquí solo se exige que sea texto (cadena vacía si el episodio no trae una regla con técnica).

const allEvidence = [...(context.evidence ?? []), ...(context.context_evidence ?? [])];
const allowed = new Set(allEvidence.map(e => e.event_id));
let ids = analysis.evidence_ids;
if (!Array.isArray(ids) || !ids.length || ids.some(id => typeof id !== 'string' || !allowed.has(id))) fail('IDs ausentes o ajenos al contexto.');
// Repetir una cita no es un error; se quitan duplicados en vez de rechazar (antes lanzaba 'IDs duplicados').
ids = [...new Set(ids)];
analysis.evidence_ids = ids;
const hypIds = hypotheses.flatMap(h => [...h.a_favor, ...h.en_contra]);
if (hypIds.some(id => typeof id !== 'string' || !allowed.has(id))) fail('hipotesis cita IDs ajenos al contexto.');
// CBR: casos_citados debe ser un subconjunto de similar_cases del contexto (vacío si no hubo casos).
const allowedCases = new Set((context.similar_cases ?? []).map(k => k.case_incident_id));
let citedCases = analysis.casos_citados;
if (!Array.isArray(citedCases)) fail('casos_citados debe ser una lista.');
if (citedCases.some(id => !Number.isInteger(id) || !allowedCases.has(id))) fail('casos_citados cita un caso que no está en similar_cases (' + citedCases.join(', ') + ').');
// Repetir un caso no es un error; se quitan duplicados en vez de rechazar.
citedCases = [...new Set(citedCases)];
analysis.casos_citados = citedCases;
const prose = [analysis.resumen, analysis.por_que_esta_prioridad, analysis.tecnica_attack, ...timeline.map(h => h.hecho), ...hypotheses.map(h => h.explicacion),
  ...checks.map(c => c.que), ...actions, ...missing];

// Coherencia con la prioridad decidida por las reglas (igual que la v0.5): la IA la explica, no la cambia ni inventa reglas.
const given = String(context.priority?.priority ?? '');
const rules = context.priority?.rules ?? [];
const citableLevels = new Set([given, ...rules.flatMap(r => [r.level, ...(String(r.description ?? '').match(/\bP[0-4]\b/g) ?? [])])]);
const mentionedLevels = [...new Set(prose.flatMap(s => s.match(/\bP[0-4]\b/g) ?? []))];
const otherLevels = mentionedLevels.filter(p => !citableLevels.has(p));
if (otherLevels.length) fail('menciona un nivel que no es el calculado ni el de sus reglas (' + otherLevels.join(', ') + '; prioridad ' + given + ').');
const claim = /\b(?:prioridad|episodio)\s+(?:(?:es|era|ser[ií]a|queda|quedar[ií]a|pasa\s+a|sube\s+a|baja\s+a|debe\s+ser|deber[ií]a\s+ser|del\s+episodio|calculada|asignada|final|real)\s+)*(P[0-4])\b/gi;
const claimedLevels = [...new Set(prose.flatMap(s => [...s.matchAll(claim)].map(m => m[1].toUpperCase())))].filter(p => p !== given);
if (claimedLevels.length) fail('presenta como prioridad un nivel distinto del calculado (' + claimedLevels.join(', ') + ' en lugar de ' + given + ').');
if (!analysis.por_que_esta_prioridad.includes(given)) fail('por_que_esta_prioridad no indica la prioridad calculada (' + given + ').');
const contextRules = new Set(rules.map(r => r.rule));
const ruleToken = /\b(B1|I[1-9]|T[1-6]|F9|E[0-3]|A[01]|X1|V[12])\b/g;
// C1 y C2 también significan "comando y control" (firmas, IOC): solo cuentan como regla tras "regla(s)".
const ruleList = /\b[Rr]eglas?\s+((?:[A-Z][0-9]\b[\s,y\/e]*)+)/g;
const mentionedRules = [...new Set(prose.flatMap(s => [...(s.match(ruleToken) ?? []),
  ...[...s.matchAll(ruleList)].flatMap(m => m[1].match(/\bC[12]\b/g) ?? [])]))];
const unknownRules = mentionedRules.filter(r => !contextRules.has(r));
if (unknownRules.length) fail('cita reglas que no están en el contexto (' + unknownRules.join(', ') + ').');

// Avisos (no rechazan; la evaluación queda "con avisos" para que el analista la mire con más cuidado).
const contentFlags = [];
const contextText = JSON.stringify(context);
const ips = [...new Set(prose.flatMap(s => s.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? []))];
const foreignIps = ips.filter(ip => !contextText.includes('"' + ip + '"') && !contextText.includes(ip + ':') && !contextText.includes(ip + '/'));
if (foreignIps.length) {
  contentFlags.push({code: 'ip_not_in_context', excerpts: foreignIps,
    explanation: 'La IA menciona direcciones IP que no están en el contexto del episodio. Comprobar que no sean inventadas.'});
}
// PF-20 (proporcionalidad): la contención solo es proporcional en P3-P4 o con indicios claros de compromiso.
// En P0-P2 se marca como aviso para que el analista revise, no se rechaza (no romper el carril).
const sinTildes = s => s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
const contencion = /\b(aislar|aislamiento|aisl[ae]n?|bloquear|bloqueo|bloquee\w*|deshabilitar|desactivar|cuarentena|desconectar|desconexion|apagar|suspender|contener|contencion)\b/;
if (!['P3', 'P4'].includes(given)) {
  const desproporcionadas = actions.filter(a => contencion.test(sinTildes(a)));
  if (desproporcionadas.length) contentFlags.push({code: 'accion_desproporcionada', excerpts: desproporcionadas,
    explanation: 'Propone contención en prioridad ' + given + '. La contención (aislar, bloquear, deshabilitar cuentas) solo es proporcional en P3-P4 o con indicios de compromiso; en P0-P2 conviene verificar, vigilar y preservar evidencia.'});
}
// PF-19 (calidad factual): puertos citados que no aparecen en el contexto (las IP ya se comprueban arriba).
const citedPorts = [...new Set(prose.flatMap(s => [...s.matchAll(/\bpuertos?\s+(\d{1,5})\b/gi)].map(m => m[1])))];
const foreignPorts = citedPorts.filter(p => !contextText.includes(':' + p) && !new RegExp('\\b' + p + '\\b').test(contextText));
if (foreignPorts.length) contentFlags.push({code: 'puerto_no_en_contexto', excerpts: foreignPorts,
  explanation: 'La IA menciona puertos que no están en el contexto del episodio. Comprobar que no sean inventados.'});
const long = [['resumen', analysis.resumen, 140], ['por_que_esta_prioridad', analysis.por_que_esta_prioridad, 140],
  ['tecnica_attack', analysis.tecnica_attack, 70],
  ...hypotheses.map(h => ['hipotesis', h.explicacion, 80]), ...timeline.map(h => ['cronologia', h.hecho, 40]),
  ...checks.map(c => ['que_revisar', c.que, 40]), ...actions.map(a => ['acciones_recomendadas', a, 40]),
  ...missing.map(m => ['falta_informacion', m, 35])].filter(([, s, max]) => words(s) > max).map(([k]) => k);
if (long.length) contentFlags.push({code: 'text_too_long', excerpts: [...new Set(long)], explanation: 'Algún texto supera la longitud pedida.'});
const uncited = [...allowed].filter(id => !ids.includes(id));
const laboratory = [...new Set(allEvidence.filter(e =>
  e.episode_dataset_label === 'synthetic' || e.event_dataset_label === 'synthetic'
).map(e => e.event_id))];
// Misma comprobación léxica que la v0.5: no detecta la verdad, solo una afirmación de procedencia sintética sin etiquetas.
const syntheticAssertion = /\b(?:son|es|eran|era|serian|seria)\s+(?:de\s+(?:origen|procedencia)\s+)?sintetic[oa]s?\b|\b(?:etiquetad[oa]s?|clasificad[oa]s?)\s+como\s+sintetic[oa]s?\b/;
const flagged = laboratory.length ? [] : prose.filter(sentence => {
  const normalized = sentence.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
  const withoutNegations = normalized.replace(/\bno\s+(?:son|es|eran|era|serian|seria)\s+sintetic[oa]s?\b/g, '');
  return syntheticAssertion.test(withoutNegations);
});
if (flagged.length) {
  contentFlags.push({code: 'possible_unsupported_synthetic_assertion', source: 'deterministic_lexical_check', excerpts: flagged,
    explanation: 'Se detectó una posible afirmación de procedencia sintética sin etiquetas que la respalden. Revisar y corregir; no inferir procedencia real.'});
}
const behavior = (context.evidence ?? []).filter(e => e.source === 'Isolation Forest').map(e => e.event_id);
if (behavior.length && !behavior.some(id => ids.includes(id))) {
  contentFlags.push({code: 'behavior_evidence_not_cited', explanation: 'No se cita ninguna evidencia Behavior del caso.'});
}
const topLevel = ['P4', 'P3', 'P2', 'P1', 'P0'].find(p => (context.evidence ?? []).some(e => e.level === p));
const highest = (context.evidence ?? []).filter(e => e.level === topLevel).map(e => e.event_id);
if (highest.length && !highest.some(id => ids.includes(id))) {
  contentFlags.push({code: 'priority_evidence_not_cited',
    explanation: 'No se cita ninguna evidencia del nivel más alto de la evidencia (' + topLevel + '), que determina la prioridad ' + given + '.'});
}
const usage = response.usage ?? {};
const runtime = {provider: 'groq', model: response.model ?? null, output_schema: 'pegaso-ai-0.6',
  total_seconds: usage.total_time ?? null, queue_seconds: usage.queue_time ?? null,
  prompt_tokens: usage.prompt_tokens ?? null, generated_tokens: usage.completion_tokens ?? null};
return [{ json: {
  analysis,
  context: {incident_id: context.episode.incident_id, priority: context.priority,
    operational_context: context.operational_context, evidence_summary: context.evidence_summary},
  runtime,
  validation: {
    version: 'pegaso-correlated-ai-validator-0.6',
    structure_valid: true, cited_ids_exist: true, priority_consistent: true,
    factual_accuracy_verified: false,
    status: contentFlags.length ? 'needs_correction' : 'pending_human_review',
    human_review_required: true,
    content_flags: contentFlags,
    uncited_context_event_ids: uncited,
    laboratory_context_event_ids: laboratory,
    ejecucion: {proveedor: 'groq', modelo: runtime.model, formato: 'pegaso-ai-0.6', motivo_respaldo: null},
    review_notes: [
      'Comprobar que las afirmaciones estén sustentadas por los eventos citados.',
      'Comprobar que la explicación de la prioridad use solo las reglas del contexto.',
      'Se comprueban IP, puertos y reglas contra el contexto; los conteos y las horas aún requieren revisión humana.',
      'Las hipótesis son posibilidades, no conclusiones: la conclusión es del analista.'
    ]
  }
} }];
