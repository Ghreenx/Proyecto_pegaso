#!/usr/bin/env python3
"""Arma la hoja de puntuación a ciegas de la prueba de modelos locales (en el PC, con los resultados del servidor).
Uso: python deploy/n8n/probar-modelos/armar_hoja_ciega.py <pegaso-probar-modelos.tgz> [carpeta_destino]
Deja en la carpeta (por defecto, la del .tgz):
  * hoja_ciega.html: para cada caso, el contexto y los análisis aceptados como A, B, C en orden al azar,
    SIN los nombres de los modelos. Se abre con doble clic; no se conecta a Internet.
  * clave.json: qué modelo es cada letra. No la abras hasta terminar: la página la pide para calcular los resultados.
Entran la base y los candidatos que pasaron la parte automática, y solo los casos con al menos dos análisis
aceptados (con o sin avisos): sin dos no hay qué comparar."""
import hashlib
import json
import os
import random
import secrets
import sys
import tarfile

LETRAS = "ABCDEFGH"


def leer_tgz(path):
    """Lee muestra.json y resultados.jsonl del .tgz sin extraer nada al disco."""
    found = {}
    with tarfile.open(path, "r:gz") as tar:
        for m in tar.getmembers():
            name = os.path.basename(m.name)
            if m.isfile() and name in ("muestra.json", "resultados.jsonl"):
                found[name] = tar.extractfile(m).read().decode("utf-8")
    for name in ("muestra.json", "resultados.jsonl"):
        if name not in found:
            raise SystemExit(f"FALLO: el .tgz no tiene {name}")
    return json.loads(found["muestra.json"]), [json.loads(l) for l in found["resultados.jsonl"].splitlines() if l.strip()]


def armar(muestra, filas, seed):
    inicio = next((f for f in filas if f.get("tipo") == "inicio"), None)
    if not inicio:
        raise SystemExit("FALLO: los resultados no tienen la línea de inicio (¿la prueba terminó?)")
    # Solo la base y los candidatos que pasaron la parte automática: a los demás ya los descartó la regla.
    pasan = [f["modelo"] for f in filas if f.get("tipo") == "decision" and f.get("pasa_automatica")]
    if not pasan:
        raise SystemExit("Ningún candidato pasó la parte automática: no hace falta la hoja ciega y se queda la base "
                         + inicio["base"] + ".")
    incluidos = {inicio["base"], *pasan}
    contextos = {r["id"]: r["context_payload"] for r in muestra}
    por_caso = {}
    for f in filas:
        if (f.get("tipo") == "resultado" and f.get("modelo") in incluidos and f.get("resultado") in ("aceptado", "con_avisos")
                and isinstance(f.get("analisis"), dict)):
            por_caso.setdefault(f["job_id"], {})[f["modelo"]] = f["analisis"]
    orden = {f["job_id"]: f["caso"] for f in filas if f.get("tipo") == "resultado"}
    rng = random.Random(seed)
    casos, clave = [], {}
    for job_id in sorted(por_caso, key=orden.get):
        modelos = sorted(por_caso[job_id])
        if len(modelos) < 2 or job_id not in contextos:
            continue
        rng.shuffle(modelos)
        letras = dict(zip(LETRAS, modelos))
        ctx = contextos[job_id]
        casos.append({"job_id": job_id, "incident_id": ctx["episode"]["incident_id"], "contexto": ctx,
                      "analisis": {l: por_caso[job_id][m] for l, m in letras.items()}})
        clave[str(job_id)] = letras
    hoja = hashlib.sha256(str(seed).encode()).hexdigest()[:12]
    datos = {"hoja": hoja, "casos": casos, "total_muestra": len(muestra)}
    return datos, {"hoja": hoja, "semilla": seed, "base": inicio["base"], "candidatos": pasan, "casos": clave}


PAGINA = r"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hoja ciega de modelos</title>
<style>
:root { --bg: #f6f7f9; --card: #fff; --ink: #1d2433; --muted: #5d6677; --line: #dde1e8; --acc: #2457c5; --ok: #1f7a4d; }
@media (prefers-color-scheme: dark) { :root { --bg: #14171d; --card: #1c2029; --ink: #e6e9ef; --muted: #9aa3b2; --line: #2e3442; --acc: #7da2ff; --ok: #5cc18d; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 15px/1.5 system-ui, sans-serif; }
header { position: sticky; top: 0; z-index: 1; background: var(--card); border-bottom: 1px solid var(--line); padding: 10px 16px; display: flex; flex-wrap: wrap; gap: 8px 16px; align-items: center; }
header h1 { font-size: 17px; margin: 0; }
main { max-width: 1100px; margin: 0 auto; padding: 16px; }
.nota { color: var(--muted); font-size: 13px; }
button, .boton { font: inherit; border: 1px solid var(--line); background: var(--card); color: var(--ink); border-radius: 6px; padding: 4px 10px; cursor: pointer; }
button.primario { background: var(--acc); border-color: var(--acc); color: #fff; }
.caso { background: var(--card); border: 1px solid var(--line); border-radius: 10px; margin: 0 0 20px; padding: 14px 16px; }
.caso h2 { font-size: 16px; margin: 0 0 6px; }
.caso.hecho h2::after { content: "  ✓ puntuado"; color: var(--ok); font-size: 13px; }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
td, th { border-top: 1px solid var(--line); padding: 3px 6px; text-align: left; vertical-align: top; }
.tabla { overflow-x: auto; }
details { margin: 6px 0 10px; }
.analisis { display: grid; gap: 12px; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); margin-top: 10px; }
.an { border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
.an h3 { margin: 0 0 6px; font-size: 15px; }
.an dt { font-weight: 600; font-size: 13px; color: var(--muted); margin-top: 6px; }
.an dd { margin: 0; }
.an ul { margin: 0; padding-left: 18px; }
.puntos { margin-top: 10px; border-top: 1px dashed var(--line); padding-top: 8px; font-size: 13px; }
.puntos div { display: flex; flex-wrap: wrap; gap: 4px 10px; align-items: center; margin: 3px 0; }
.puntos span.crit { width: 80px; font-weight: 600; }
.pref { margin-top: 10px; display: flex; flex-wrap: wrap; gap: 6px 14px; align-items: center; }
textarea { width: 100%; font: inherit; margin-top: 6px; background: var(--card); color: var(--ink); border: 1px solid var(--line); border-radius: 6px; }
#resultados { background: var(--card); border: 2px solid var(--acc); border-radius: 10px; padding: 14px 16px; margin-bottom: 20px; }
</style>
</head>
<body>
<header>
  <h1>Hoja ciega de modelos</h1>
  <span id="avance" class="nota"></span>
  <button id="descargar">Descargar puntuaciones</button>
  <label class="boton">Cargar puntuaciones <input id="cargar" type="file" accept=".json" hidden></label>
  <label class="boton primario">Ver resultados (cargar clave.json) <input id="clave" type="file" accept=".json" hidden></label>
</header>
<main>
<p class="nota">Puntúa cada análisis de 1 (muy mal) a 5 (muy bien) sin buscar qué modelo es. <b>Exactitud:</b> lo que dice está en la evidencia, sin inventar. <b>Claridad:</b> lo entiende un analista que no conoce PEGASO. <b>Utilidad:</b> ayuda a decidir qué revisar y qué hacer. Las puntuaciones se guardan en este navegador; descárgalas al terminar para la tesis.</p>
<div id="resultados" hidden></div>
<div id="casos"></div>
</main>
<script id="datos" type="application/json">__DATOS__</script>
<script>
const DATOS = JSON.parse(document.getElementById('datos').textContent);
const CLAVE_LS = 'pegaso-hoja-ciega-' + DATOS.hoja;
const CRITERIOS = [['exactitud', 'Exactitud'], ['claridad', 'Claridad'], ['utilidad', 'Utilidad']];
const CAMPOS = [['summary', 'Resumen'], ['assessment', 'Evaluación'], ['priority_explanation', 'Explicación de la prioridad'],
  ['confidence', 'Confianza'], ['evidence_ids', 'Evidencias citadas'], ['verification', 'Verificaciones'],
  ['recommended_actions', 'Acciones recomendadas'], ['limitations', 'Limitaciones']];
const CONFIANZA = { low: 'baja', medium: 'media', high: 'alta' };
let puntos = {};
try { puntos = JSON.parse(localStorage.getItem(CLAVE_LS) || '{}'); } catch { puntos = {}; }
const guardar = () => { try { localStorage.setItem(CLAVE_LS, JSON.stringify(puntos)); } catch { /* sin almacenamiento: queda la descarga */ } };

function el(tag, attrs, ...hijos) {
  const e = document.createElement(tag);
  Object.entries(attrs || {}).forEach(([k, v]) => k === 'class' ? e.className = v : e.setAttribute(k, v));
  hijos.flat().forEach(h => e.append(h instanceof Node ? h : document.createTextNode(String(h ?? ''))));
  return e;
}
function tablaEvidencias(lista) {
  if (!lista?.length) return el('p', { class: 'nota' }, 'Sin evidencias.');
  const fila = e => {
    const resto = Object.entries(e).filter(([k]) => !['event_id', 'level', 'rule', 'source'].includes(k))
      .map(([k, v]) => k + '=' + (typeof v === 'object' ? JSON.stringify(v) : v)).join(' · ');
    return el('tr', {}, el('td', {}, e.event_id), el('td', {}, e.level), el('td', {}, e.rule), el('td', {}, e.source), el('td', {}, resto));
  };
  return el('div', { class: 'tabla' }, el('table', {}, el('tr', {}, ['event_id', 'nivel', 'regla', 'fuente', 'detalle'].map(t => el('th', {}, t))), lista.map(fila)));
}
function completo(caso) {
  const p = puntos[caso.job_id];
  return !!p && !!p.preferencia && Object.keys(caso.analisis).every(l => CRITERIOS.every(([c]) => p[l]?.[c]));
}
function avance() {
  const hechos = DATOS.casos.filter(completo).length;
  document.getElementById('avance').textContent = 'Puntuados: ' + hechos + ' de ' + DATOS.casos.length + ' casos' +
    (DATOS.total_muestra > DATOS.casos.length ? ' (de ' + DATOS.total_muestra + ' en la muestra; el resto no tuvo dos análisis aceptados)' : '');
  DATOS.casos.forEach(c => document.getElementById('caso-' + c.job_id).classList.toggle('hecho', completo(c)));
}
function radio(nombre, valor, marcado, alCambiar) {
  const i = el('input', { type: 'radio', name: nombre, value: valor });
  i.checked = marcado;
  i.addEventListener('change', alCambiar);
  return el('label', {}, i, ' ' + valor);
}
function pintarCaso(caso) {
  const ctx = caso.contexto, pr = ctx.priority || {};
  const p = puntos[caso.job_id] ||= {};
  const letras = Object.keys(caso.analisis);
  const tarjetas = letras.map(l => {
    const a = caso.analisis[l];
    const dl = el('dl', {}, CAMPOS.map(([k, t]) => {
      let v = a[k];
      if (k === 'confidence') v = CONFIANZA[v] || v;
      const dd = Array.isArray(v) ? el('dd', {}, el('ul', {}, v.map(x => el('li', {}, x)))) : el('dd', {}, v);
      return [el('dt', {}, t), dd];
    }));
    const filas = CRITERIOS.map(([c, t]) => el('div', {}, el('span', { class: 'crit' }, t),
      [1, 2, 3, 4, 5].map(n => radio('p-' + caso.job_id + '-' + l + '-' + c, n, p[l]?.[c] === n,
        () => { (p[l] ||= {})[c] = n; guardar(); avance(); }))));
    return el('div', { class: 'an' }, el('h3', {}, 'Análisis ' + l), dl, el('div', { class: 'puntos' }, filas));
  });
  const pref = el('div', { class: 'pref' }, el('b', {}, '¿Cuál prefieres?'),
    [...letras, 'Iguales'].map(v => radio('pref-' + caso.job_id, v, p.preferencia === v, () => { p.preferencia = v; guardar(); avance(); })));
  const com = el('textarea', { rows: 2, placeholder: 'Comentario corto (opcional)' });
  com.value = p.comentario || '';
  com.addEventListener('input', () => { p.comentario = com.value; guardar(); });
  return el('section', { class: 'caso', id: 'caso-' + caso.job_id },
    el('h2', {}, 'Episodio ' + caso.incident_id + ' · ' + (pr.priority || '?')),
    el('p', { class: 'nota' }, pr.level_meaning || ''),
    el('div', {}, (pr.rules || []).map(r => el('div', {}, el('b', {}, 'Regla ' + r.rule + (r.level ? ' (' + r.level + ')' : '') + ': '), r.description))),
    el('details', (ctx.evidence || []).length <= 10 ? { open: '' } : {}, el('summary', {}, 'Evidencias (' + (ctx.evidence || []).length + ')'), tablaEvidencias(ctx.evidence)),
    (ctx.context_evidence || []).length ? el('details', {}, el('summary', {}, 'Contexto relacionado (' + ctx.context_evidence.length + ')'), tablaEvidencias(ctx.context_evidence)) : '',
    el('p', { class: 'nota' }, 'Contexto operativo: ' + JSON.stringify(ctx.operational_context ?? null) + ' · Evidencias: ' + JSON.stringify(ctx.evidence_summary ?? null)),
    el('div', { class: 'analisis' }, tarjetas), pref, com);
}
function descargar(nombre, obj) {
  const a = el('a', { href: URL.createObjectURL(new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' })), download: nombre });
  document.body.append(a); a.click(); a.remove();
}
function leerArchivo(input, alLeer) {
  input.addEventListener('change', () => {
    const f = input.files[0];
    if (!f) return;
    f.text().then(t => alLeer(JSON.parse(t))).catch(e => alert('No se pudo leer el archivo: ' + e.message)).finally(() => { input.value = ''; });
  });
}
function resultados(clave) {
  if (clave.hoja !== DATOS.hoja) { alert('Esa clave es de otra hoja.'); return; }
  const modelos = [clave.base, ...clave.candidatos];
  const acc = Object.fromEntries(modelos.map(m => [m, { analisis: 0, suma: { exactitud: 0, claridad: 0, utilidad: 0 }, preferido: 0 }]));
  let casos = 0, iguales = 0;
  for (const caso of DATOS.casos.filter(completo)) {
    casos++;
    const p = puntos[caso.job_id], letras = clave.casos[caso.job_id];
    for (const [l, m] of Object.entries(letras)) {
      acc[m].analisis++;
      CRITERIOS.forEach(([c]) => { acc[m].suma[c] += p[l][c]; });
    }
    if (p.preferencia === 'Iguales') iguales++; else acc[letras[p.preferencia]].preferido++;
  }
  const media = (m, c) => acc[m].analisis ? Math.round(acc[m].suma[c] / acc[m].analisis * 100) / 100 : null;
  const tabla = modelos.filter(m => acc[m].analisis).map(m => ({ modelo: m, base: m === clave.base, analisis: acc[m].analisis,
    exactitud: media(m, 'exactitud'), claridad: media(m, 'claridad'), utilidad: media(m, 'utilidad'), preferido: acc[m].preferido }));
  const b = tabla.find(t => t.base);
  const caja = document.getElementById('resultados');
  caja.replaceChildren(el('h2', {}, 'Resultados (' + casos + ' casos puntuados; iguales: ' + iguales + ')'),
    el('div', { class: 'tabla' }, el('table', {}, el('tr', {}, ['modelo', 'análisis', 'exactitud', 'claridad', 'utilidad', 'preferido', 'regla'].map(t => el('th', {}, t))),
      tabla.map(t => el('tr', {}, el('td', {}, t.modelo + (t.base ? ' (base)' : '')), el('td', {}, t.analisis), el('td', {}, t.exactitud),
        el('td', {}, t.claridad), el('td', {}, t.utilidad), el('td', {}, t.preferido),
        el('td', {}, t.base || !b ? '' : (CRITERIOS.every(([c]) => t[c] >= b[c]) ? 'igual o mejor en las tres' : 'peor en alguna')))))),
    el('p', { class: 'nota' }, 'Regla: se cambia de modelo solo si el candidato pasó la parte automática y queda igual o mejor que la base en las tres medias.'),
    el('button', { class: 'primario' }, 'Descargar resultado (JSON)'));
  caja.querySelector('button').addEventListener('click', () => descargar('resultado_ciego.json',
    { hoja: DATOS.hoja, clave, casos_puntuados: casos, iguales, tabla, puntuaciones: puntos }));
  caja.hidden = false;
  caja.scrollIntoView();
}
const lista = document.getElementById('casos');
DATOS.casos.forEach(c => lista.append(pintarCaso(c)));
if (!DATOS.casos.length) lista.append(el('p', {}, 'No hay casos con al menos dos análisis aceptados: no hay nada que comparar a ciegas.'));
avance();
document.getElementById('descargar').addEventListener('click', () => descargar('puntuaciones_' + DATOS.hoja + '.json', { hoja: DATOS.hoja, puntuaciones: puntos }));
leerArchivo(document.getElementById('cargar'), d => {
  if (d.hoja !== DATOS.hoja) { alert('Esas puntuaciones son de otra hoja.'); return; }
  puntos = d.puntuaciones || {}; guardar(); lista.replaceChildren(...DATOS.casos.map(pintarCaso)); avance();
});
leerArchivo(document.getElementById('clave'), resultados);
</script>
</body>
</html>
"""


def main(tgz, dest=None):
    dest = dest or os.path.dirname(os.path.abspath(tgz))
    muestra, filas = leer_tgz(tgz)
    datos, clave = armar(muestra, filas, secrets.randbits(48))
    os.makedirs(dest, exist_ok=True)
    incrustado = json.dumps(datos, ensure_ascii=False).replace("</", "<\\/")
    html = os.path.join(dest, "hoja_ciega.html")
    with open(html, "w", encoding="utf-8", newline="\n") as f:
        f.write(PAGINA.replace("__DATOS__", incrustado))
    with open(os.path.join(dest, "clave.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(clave, f, ensure_ascii=False, indent=2)
    print(f"{html}: {len(datos['casos'])} casos para puntuar (de {datos['total_muestra']} en la muestra)")
    print(f"{os.path.join(dest, 'clave.json')}: no la abras hasta terminar")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
