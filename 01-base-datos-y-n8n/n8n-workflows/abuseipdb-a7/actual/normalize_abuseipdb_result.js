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
const ttlHours = score === 0 ? 168 : 24;
result.lookup_status = 'success';
result.ti_status = score === 0 ? 'no_negative_reputation' : 'reputation_signal';
result.reason = 'Respuesta verificada; score cero no equivale a destino seguro.';
result.ti_record = {
  indicator_type: 'ip', indicator_value: address, provider: 'AbuseIPDB',
  provider_score: score, verdict: null,
  metadata: {
    reputation_state: result.ti_status, abuse_confidence_score: score,
    total_reports: data.totalReports ?? null,
    distinct_users: data.numDistinctUsers ?? null,
    last_reported_at: data.lastReportedAt ?? null,
    is_public: data.isPublic ?? null, is_whitelisted: data.isWhitelisted ?? null,
    is_tor: data.isTor ?? null, country_code: data.countryCode ?? null,
    isp: data.isp ?? null, organization: data.isp ?? null,
    domain: data.domain ?? null, usage_type: data.usageType ?? null,
    hostnames: data.hostnames ?? [], cache_ttl_hours: ttlHours,
    max_age_in_days: 30
  },
  queried_at: now.toISOString(),
  expires_at: new Date(now.getTime() + ttlHours * 3600000).toISOString()
};
result.ti_records = [result.ti_record];
return {json: result};
