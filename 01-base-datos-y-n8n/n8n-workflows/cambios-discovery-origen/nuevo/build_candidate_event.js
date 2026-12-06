const x = $json;

/* Origen del registro en archives.json (lo envía pegaso_destination_discovery.py).
   Cada ejecución procede de un único POST al Webhook, así que se lee de ahí,
   y solo se usa si corresponde al mismo evento. Si no está, queda en null. */
let archive = {};
try {
  const webhook = $('Webhook').first().json;
  const body = webhook.body ?? webhook;
  if (x.source_event_id && body.source_event_id === x.source_event_id) {
    archive = body;
  }
} catch (e) {
  archive = {};
}

const eventId =
  `ti:${x.source_event_id ?? 'unknown'}:${x.session_id ?? 'nosession'}:${x.dst_ip ?? 'nodst'}`;

return {
  json: {
    schema_version: "1.0",

    event: {
      id: eventId,
      time: x.event_time,
      class: "threat_intelligence_positive",
      action: x.firewall_action ?? null
    },

    source: {
      type: "threat_intelligence",
      vendor: "PEGASO",
      product: "Destination Discovery",
      site: String(x.source_event_id ?? "")
  .startsWith("fortigate:TU_SERIE_FORTIGATE:")
    ? "p5"
    : null,
      sensor: null
    },

    src: {
      ip: x.src_ip,
      port: x.src_port ?? null,
      zone: null
    },

    dst: {
      ip: x.dst_ip,
      port: x.dst_port ?? null,
      zone: null
    },

    network: {
      transport: x.transport ?? null,
      application: null,
      direction: "outbound",
      direction_source: "pegaso_destination_discovery",
      community_id: null
    },

    dns: {
      query: null,
      rrtype: null,
      resolver_ip: null
    },

    observables: [
      {
        type: "ip",
        value: x.indicator_value
      }
    ],

    detection: {
      signature: `Threat Intelligence positiva: ${(x.providers ?? []).join(", ")}`,
      category: "threat_intelligence",
      source_severity: null
    },

    wazuh: {
      alert_id: null,
      rule_id: null,
      level: null,
      groups: [],
      manager: null,
      agent_id: null,
      agent_name: null,
      location: null
    },

    provenance: {
      original_source: "FortiGate",
      original_event_id: x.source_event_id,
      source_module: x.source_module,
      archive_id: archive.archive_id ?? null,
      archive_timestamp: archive.archive_timestamp ?? null,
      archive_file: archive.archive_file ?? null,
      archive_offset: archive.archive_offset ?? null,
      archive_sha256: archive.archive_sha256 ?? null,
      // Solo en eventos TI positivos: texto exacto del registro FortiGate
      archive_record: archive.archive_record ?? null
    },

    extensions: {
     threat_intelligence: {
  status: x.ti_status,

  // Fuentes que aportan evidencia positiva
  providers: x.providers,
  provider_count: x.provider_count,
  multi_source: x.multi_source,

  // Todas las fuentes TI disponibles para auditoría
  all_providers: x.all_providers ?? [],
  all_provider_count: x.all_provider_count ?? 0,

  // Evidencia positiva específicamente utilizada
  positive_records: x.positive_ti_records ?? [],

  // Contexto TI completo
  records: x.ti_records ?? []
},

      firewall: {
        session_id: x.session_id,
        action: x.firewall_action
      }
    },

    normalization: {
      module: "pegaso_destination_discovery",
      normalized_at: new Date().toISOString()
    },

    routing: {
      route: "candidate",
      reason: "positive_threat_intelligence"
    }
  }
};