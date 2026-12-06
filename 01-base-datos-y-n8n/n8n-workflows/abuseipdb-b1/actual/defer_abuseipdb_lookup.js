return {json: {
  request: $json.request,
  discovery_event: $json.request.discovery_event ?? null,
  checked_at: new Date().toISOString(),
  lookup_status: 'deferred_rate_limit',
  http_status: null,
  ti_status: 'lookup_unavailable', ti_record: null, ti_records: [],
  raw_response: {}, rate_headers: {}, pause_provider: false,
  blocked_until: $json.blocked_until ?? null,
  manual_hold: $json.manual_hold ?? false,
  reason: 'Consulta no realizada: espera compartida de AbuseIPDB. No se asigna reputación.'
}};
