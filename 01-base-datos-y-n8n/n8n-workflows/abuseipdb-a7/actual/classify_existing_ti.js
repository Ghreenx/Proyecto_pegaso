const records = $json.ti_records ?? [];

const positive = [];
const reputation = [];
const noNegative = [];
const unclassified = [];

for (const record of records) {

  const provider = String(
    record.provider ?? ''
  ).trim().toLowerCase();

  const verdict = String(
    record.verdict ?? ''
  ).trim().toLowerCase();


  // ==========================================================
  // 1. TI POSITIVA
  // ThreatFox / URLhaus
  // ==========================================================

  if (
    (provider === 'threatfox' ||
     provider === 'urlhaus') &&
    verdict === 'listed'
  ) {
    positive.push(record);
    continue;
  }


  // ==========================================================
  // 2. REPUTACIÓN ABUSEIPDB
  // ==========================================================

  if (provider === 'abuseipdb') {

    const rawScore = record.provider_score;
    const score = (typeof rawScore === 'number' ||
      (typeof rawScore === 'string' && /^\d+$/.test(rawScore))) ? Number(rawScore) : NaN;

    if (!Number.isInteger(score) || score < 0 || score > 100) {
      unclassified.push(record);
      continue;
    }

    if (score > 0) {
      reputation.push(record);
      continue;
    }

    if (score === 0) {
      noNegative.push(record);
      continue;
    }

    unclassified.push(record);
    continue;
  }


  // ==========================================================
  // 3. FUENTE NO INTERPRETADA
  // ==========================================================

  unclassified.push(record);
}


// ============================================================
// ESTADO FINAL AUTOMÁTICO
// ============================================================

let ti_status;

if (positive.length > 0) {

  ti_status = 'positive_ti';

} else if (reputation.length > 0) {

  ti_status = 'reputation_signal';

} else if (
  noNegative.length > 0 &&
  unclassified.length === 0
) {

  ti_status = 'no_negative_reputation';

} else {

  ti_status = 'known_unclassified';
}


// ============================================================
// SALIDA
// ============================================================

return {
  json: {

    ...$json,

    ti_status,

    ti_summary: {

      provider_count:
        new Set(
          records
            .map(r => r.provider)
            .filter(Boolean)
        ).size,

      record_count:
        records.length,

      positive_count:
        positive.length,

      reputation_count:
        reputation.length,

      no_negative_count:
        noNegative.length,

      unclassified_count:
        unclassified.length
    }
  }
};