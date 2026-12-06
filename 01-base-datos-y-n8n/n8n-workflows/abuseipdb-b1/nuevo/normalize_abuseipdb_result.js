// Code node, Run Once for Each Item. HTTP must return statusCode/headers/body.
const gate = $('Check AbuseIPDB Availability').item.json;
const request = gate.request;
const now = new Date();
const raw = $json;
const headers = Object.fromEntries(Object.entries(raw.headers ?? {}).map(([k,v]) => [k.toLowerCase(), String(v)]));
const statusCode = Number(raw.statusCode) || null;
let body = raw.body;
if (typeof body === 'string') {
  try { body = JSON.parse(body); } catch { body = null; }
}
// v2 (A1-A3, aprobado por Leonardo el 2026-10-16, docs/fase5/abuseipdb-motivo-y-cupo.md §2.2): la consulta pide verbose.
// De la lista de reportes (hasta 10 000) solo se guarda un resumen: el recuento por categoría y las fechas van con cada
// evento (metadata.reports_summary); los 5 últimos comentarios, recortados, solo en la caché de la IP (raw_response).
// Los comentarios son texto de terceros: no se interpretan, no van a la IA ni a ninguna regla.
const MAX_COMENTARIOS = 5, MAX_CARACTERES = 200;
function limpiar(t) {
  if (typeof t !== 'string') return null;
  t = t.normalize('NFC')
    .replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF]/g, ' ')
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[correo]')
    .replace(/\s+/g, ' ').trim();
  if (!t) return null;
  const c = Array.from(t);
  return c.length > MAX_CARACTERES ? c.slice(0, MAX_CARACTERES - 1).join('') + '…' : t;
}
const fecha = v => typeof v === 'string' && Number.isFinite(Date.parse(v)) ? new Date(Date.parse(v)).toISOString() : null;
const categoriasDe = r => (Array.isArray(r.categories) ? r.categories : []).filter(id => Number.isInteger(id) && id > 0 && id < 100);
let reportsSummary = null;
if (body && typeof body === 'object' && body.data && typeof body.data === 'object' && Array.isArray(body.data.reports)) {
  const reports = body.data.reports.filter(r => r && typeof r === 'object');
  const categories = {};
  const fechas = reports.map(r => fecha(r.reportedAt)).filter(Boolean).sort();
  for (const r of reports) for (const id of categoriasDe(r)) categories[id] = (categories[id] ?? 0) + 1;
  const conTexto = reports
    .map(r => ({ reported_at: fecha(r.reportedAt), categories: categoriasDe(r),
                 reporter_country: typeof r.reporterCountryCode === 'string' && /^[A-Za-z]{2}$/.test(r.reporterCountryCode)
                   ? r.reporterCountryCode.toUpperCase() : null,
                 comment: limpiar(r.comment) }))
    .filter(r => r.comment !== null)
    .sort((a, b) => (b.reported_at ?? '').localeCompare(a.reported_at ?? ''));
  reportsSummary = {
    version: 1, max_age_in_days: 30, reports_in_response: reports.length, truncated: reports.length >= 10000,
    categories, first_report_in_window: fechas[0] ?? null, last_report_in_window: fechas[fechas.length - 1] ?? null,
    reports_without_comment: reports.length - conTexto.length,
    country_name: typeof body.data.countryName === 'string' ? body.data.countryName.slice(0, 60) : null
  };
  const { reports: _sinLista, ...resto } = body.data;
  body = { ...body, data: { ...resto, reports_latest: conTexto.slice(0, MAX_COMENTARIOS) },
           pegaso_trimmed: { reports_in_response: reports.length, kept: Math.min(MAX_COMENTARIOS, conTexto.length),
                             comment_max_chars: MAX_CARACTERES } };
}
const result = {
  request,
  discovery_event: request.discovery_event ?? null,
  checked_at: now.toISOString(),
  lookup_status: 'provider_error',
  http_status: statusCode,
  ti_status: 'lookup_unavailable',
  ti_record: null, ti_records: [],
  raw_response: body && typeof body === 'object' ? body : {},
  rate_headers: Object.fromEntries(Object.entries(headers).filter(([k]) =>
    ['retry-after','x-ratelimit-reset','x-ratelimit-remaining','x-ratelimit-limit'].includes(k))),
  pause_provider: false, blocked_until: null, manual_hold: false,
  reason: 'No se recibió una respuesta HTTP 200 válida.'
};
function futureReset() {
  const dates = [];
  const retry = headers['retry-after'];
  if (retry && /^\d+$/.test(retry)) dates.push(now.getTime() + Number(retry) * 1000);
  else if (retry) dates.push(Date.parse(retry));
  const reset = headers['x-ratelimit-reset'];
  if (reset && /^\d+$/.test(reset)) dates.push(Number(reset) * 1000);
  const valid = dates.filter(t => Number.isFinite(t) && t > now.getTime() && t < 8640000000000000);
  return valid.length ? new Date(Math.max(...valid)).toISOString() : null;
}
if (statusCode === 429 || headers['x-ratelimit-remaining'] === '0') {
  result.pause_provider = true;
  result.blocked_until = futureReset();
  result.manual_hold = result.blocked_until === null;
}
if (statusCode === 429) {
  result.lookup_status = 'rate_limited';
  result.reason = 'Cupo agotado; no se asigna reputación. Sin reset fiable se requiere revisión manual.';
  return {json: result};
}
if (statusCode !== 200 || raw.error) return {json: result};
const data = body?.data;
const value = data?.abuseConfidenceScore;
const score = (typeof value === 'number' || (typeof value === 'string' && /^\d+$/.test(value)))
  ? Number(value) : NaN;
const address = typeof data?.ipAddress === 'string' ? data.ipAddress.trim() : '';
if (!Number.isInteger(score) || score < 0 || score > 100 || !address ||
    address.toLowerCase() !== String(request.indicator_value).toLowerCase() || body?.errors) {
  result.lookup_status = 'invalid_response';
  result.reason = 'Faltan datos válidos o la IP recibida no coincide con la solicitada.';
  return {json: result};
}
// v2 (A7): con confianza menor que 25 no se crea evento ("reportes aislados"); la caché guarda lo mismo que antes.
const UMBRAL_REPUTACION = 25;
// v3 (B1.4): caché según la respuesta. 0 y en la lista blanca de AbuseIPDB o de una CDN: 30 días; 0: 7 días;
// de 1 a 24 (reportes aislados): 72 h; 25 o más: 24 h, para que lo que sí importa esté al día.
const usoCdn = typeof data.usageType === 'string' && /content delivery network/i.test(data.usageType);
const ttlHours = score === 0 ? ((data.isWhitelisted === true || usoCdn) ? 720 : 168) : score < UMBRAL_REPUTACION ? 72 : 24;
const reputationState = score === 0 ? 'no_negative_reputation' : 'reputation_signal';
result.lookup_status = 'success';
result.ti_status = score === 0 ? 'no_negative_reputation' : score < UMBRAL_REPUTACION ? 'low_reputation' : 'reputation_signal';
result.reason = 'Respuesta verificada; score cero no equivale a destino seguro.';
result.ti_record = {
  indicator_type: 'ip', indicator_value: address, provider: 'AbuseIPDB',
  provider_score: score, verdict: null,
  metadata: {
    reputation_state: reputationState, abuse_confidence_score: score,
    total_reports: data.totalReports ?? null,
    distinct_users: data.numDistinctUsers ?? null,
    last_reported_at: data.lastReportedAt ?? null,
    is_public: data.isPublic ?? null, is_whitelisted: data.isWhitelisted ?? null,
    is_tor: data.isTor ?? null, country_code: data.countryCode ?? null,
    isp: data.isp ?? null, organization: data.isp ?? null,
    domain: data.domain ?? null, usage_type: data.usageType ?? null,
    hostnames: data.hostnames ?? [], cache_ttl_hours: ttlHours,
    max_age_in_days: 30,
    ...(reportsSummary ? { reports_summary: reportsSummary } : {})
  },
  queried_at: now.toISOString(),
  expires_at: new Date(now.getTime() + ttlHours * 3600000).toISOString()
};
result.ti_records = [result.ti_record];
return {json: result};
