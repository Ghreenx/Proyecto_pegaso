// n8n Code node (cola v0.5): resumen de la ejecución de "Encolar IA v0.6".
const snapshot = Object.values($('Guardar prioridad v1').first().json)[0];
const r = $input.first().json;
const tooLarge = Array.isArray(r.too_large) ? r.too_large : [];
const resumen = {
  prioridad_v1: snapshot,
  candidatos: Number(r.candidates),
  encolados: Number(r.enqueued),
  reemplazados: Number(r.superseded),
  demasiado_grandes: tooLarge,
  trabajos: r.jobs ?? [],
};
if (tooLarge.length) {
  resumen.aviso = 'Hay episodios cuyo contexto supera 16 000 caracteres: no se encolan; revisar.';
}
return [{ json: resumen }];
