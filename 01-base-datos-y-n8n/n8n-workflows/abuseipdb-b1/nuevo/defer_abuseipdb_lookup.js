// v3 (B1): además del cupo agotado (espera compartida), Discovery aplaza por la reserva para candidatos o por ritmo.
// Store AbuseIPDB TI lo anota en ti_lookup_queue (una fila por IP y día), no en ti_lookup_attempts.
const RAZONES = {
  cupo_agotado: 'Consulta no realizada: espera compartida de AbuseIPDB. No se asigna reputación.',
  reserva: 'Consulta no realizada: Discovery ya usó sus 950 consultas del día (50 quedan para candidatos). No se asigna reputación.',
  ritmo: 'Consulta no realizada: ritmo de Discovery (máximo 10 consultas cada 15 minutos). No se asigna reputación.'
};
const motivo = Object.hasOwn(RAZONES, $json.defer_reason ?? '') ? $json.defer_reason : 'cupo_agotado';
return {json: {
  request: $json.request,
  discovery_event: $json.request.discovery_event ?? null,
  checked_at: new Date().toISOString(),
  lookup_status: 'deferred_rate_limit',
  defer_reason: motivo,
  http_status: null,
  ti_status: 'lookup_unavailable', ti_record: null, ti_records: [],
  raw_response: {}, rate_headers: {}, pause_provider: false,
  blocked_until: $json.blocked_until ?? null,
  manual_hold: $json.manual_hold ?? false,
  reason: RAZONES[motivo]
}};
