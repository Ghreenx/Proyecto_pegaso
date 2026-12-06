"""Informe en PDF de una ejecución de escenario de prueba (Fase 5).

El portal no admite JavaScript (CSP script-src 'none'), así que el botón de Informes no puede abrir el
diálogo de impresión: el PDF se genera en el servidor con su propio diseño de informe (portada con el
veredicto, métricas, visibilidad por fuente, línea de tiempo, episodios y análisis de la IA).

Solo presenta: recibe los datos ya calculados por las vistas portal.escenarios, portal.escenario_episodios
y portal.analisis_anon (030), que entregan las estaciones y los equipos seudonimizados y los textos sin IP
internas. No consulta la base ni decide nada.
"""
import datetime as dt
import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (BaseDocTemplate, Flowable, Frame, KeepTogether, PageTemplate, Paragraph, Spacer,
                                Table, TableStyle)

from . import glosario, timefmt

# ---------------------------------------------------------------------------------------------- paleta
# La del portal (static/estilo.css), para que el PDF se reconozca como de PEGASO.
MARCA = colors.HexColor("#1f4e79")
ACENTO = colors.HexColor("#2f6fb0")
TEXTO = colors.HexColor("#12203a")
SUAVE = colors.HexColor("#56657f")
TENUE = colors.HexColor("#8696b0")
BORDE = colors.HexColor("#d8e1f0")
FONDO = colors.HexColor("#eef3fb")
OK = colors.HexColor("#1a7f37")
OK_BG = colors.HexColor("#e6f4ea")
MAL = colors.HexColor("#b3261e")
MAL_BG = colors.HexColor("#fce9e7")

# Prioridad -> (texto, fondo); los mismos que las pastillas del portal.
PRIO = {
    "P4": ("#b3261e", "#fce9e7"), "P3": ("#b06a10", "#fbf0d8"), "P2": ("#2f6fb0", "#e7f0fb"),
    "P1": ("#4a5b78", "#eef2f8"), "P0": ("#6b7a92", "#eef2f8"), "INDETERMINADO": ("#6a4ea8", "#efeafb"),
}
FUENTES = [("FortiGate", "fortigate", "#1f4e79"), ("Suricata", "suricata", "#2f6fb0"),
           ("Zeek", "zeek", "#5b8fc9"), ("Isolation Forest (anomalías)", "isolation_forest", "#6a4ea8"),
           ("Otras fuentes", "otras", "#8696b0")]

ANCHO, ALTO = A4
MARGEN = 18 * mm
UTIL = ANCHO - 2 * MARGEN

# Las fuentes estándar del PDF (Helvetica) cubren el español; lo que no cubren se traduce o se cambia por «?».
_SUSTITUIR = {"→": "->", "←": "<-", "⇒": "=>", "−": "-", "≥": ">=", "≤": "<=", "≠": "!=", "✓": "", "✔": "",
              "✗": "x", " ": " ", " ": " ", " ": " "}


def texto(valor):
    """Texto seguro para Paragraph: sin caracteres fuera de la fuente y con <, > y & escapados."""
    if valor is None:
        return ""
    s = str(valor)
    for a, b in _SUSTITUIR.items():
        s = s.replace(a, b)
    s = s.encode("cp1252", "replace").decode("cp1252")
    return escape(s)


def hora(valor, segundos=True):
    return timefmt.ecuador(valor, seconds=segundos) if valor else "—"


def solo_hora(valor):
    return valor.astimezone(timefmt.ECUADOR).strftime("%H:%M:%S") if valor else "—"


def duracion(segundos):
    """3 min 12 s / 45 s / 1 h 05 min (la misma que la página del portal)."""
    return timefmt.duration(segundos)


def entre(a, b):
    return (b - a).total_seconds() if a and b else None


def porcentaje(valor):
    return "—" if valor is None else f"{float(valor) * 100:.0f} %"


def nombre_nivel(codigo):
    if not codigo:
        return "sin evaluar"
    nombre = glosario.NIVELES.get(codigo, (codigo,))[0]
    return f"{codigo} · {nombre}"


def lista(valor):
    """Campos del análisis que llegan como lista JSON (o texto suelto)."""
    if valor is None:
        return []
    if isinstance(valor, list):
        return [x if isinstance(x, str) else str(x) for x in valor if x not in (None, "")]
    return [str(valor)]


# ---------------------------------------------------------------------------------------------- estilos
def _estilos():
    base = dict(fontName="Helvetica", textColor=TEXTO, alignment=TA_LEFT)
    return {
        "titulo": ParagraphStyle("titulo", **{**base, "fontName": "Helvetica-Bold"}, fontSize=22, leading=26),
        "subtitulo": ParagraphStyle("subtitulo", **{**base, "textColor": SUAVE}, fontSize=10.5, leading=14),
        "h2": ParagraphStyle("h2", **{**base, "fontName": "Helvetica-Bold", "textColor": MARCA}, fontSize=12.5,
                             leading=16, spaceBefore=12, spaceAfter=6, keepWithNext=1),
        "cuerpo": ParagraphStyle("cuerpo", **base, fontSize=9.5, leading=13.5, spaceAfter=4),
        "nota": ParagraphStyle("nota", **{**base, "textColor": SUAVE}, fontSize=8.3, leading=11.5),
        "celda": ParagraphStyle("celda", **base, fontSize=8.6, leading=11),
        "celda_cab": ParagraphStyle("celda_cab", **{**base, "fontName": "Helvetica-Bold", "textColor": SUAVE},
                                    fontSize=8, leading=10),
        "vineta": ParagraphStyle("vineta", **base, fontSize=9.3, leading=13, leftIndent=11, bulletIndent=2,
                                 spaceAfter=2),
        "dato_num": ParagraphStyle("dato_num", **{**base, "fontName": "Helvetica-Bold"}, fontSize=17, leading=20),
        "dato_lbl": ParagraphStyle("dato_lbl", **{**base, "textColor": SUAVE}, fontSize=8, leading=10),
    }


# ---------------------------------------------------------------------------------------------- dibujos
class BarrasFuentes(Flowable):
    """Barras horizontales: cuántos eventos de la ejecución registró cada fuente."""

    def __init__(self, filas, ancho=UTIL):
        super().__init__()
        self.filas = filas                      # [(etiqueta, n, color_hex)]
        self.ancho = ancho
        self.alto_fila = 7.2 * mm
        self.height = self.alto_fila * len(filas)
        self.width = ancho

    def wrap(self, *_):
        return self.width, self.height

    def draw(self):
        c = self.canv
        maximo = max([n for _, n, _ in self.filas] + [1])
        col_etq, col_num = 58 * mm, 16 * mm
        largo = self.ancho - col_etq - col_num
        for i, (etiqueta, n, color) in enumerate(self.filas):
            y = self.height - (i + 1) * self.alto_fila + 2 * mm
            c.setFillColor(TEXTO)
            c.setFont("Helvetica", 9)
            c.drawString(0, y + 1, texto_plano(etiqueta))
            c.setFillColor(FONDO)
            c.roundRect(col_etq, y - 0.6 * mm, largo, 4.6 * mm, 2.3 * mm, stroke=0, fill=1)
            if n:
                c.setFillColor(colors.HexColor(color))
                c.roundRect(col_etq, y - 0.6 * mm, max(4.6 * mm, largo * n / maximo), 4.6 * mm, 2.3 * mm,
                            stroke=0, fill=1)
            c.setFillColor(TEXTO if n else TENUE)
            c.setFont("Helvetica-Bold", 9.5)
            c.drawRightString(self.ancho, y + 1, f"{n:,}".replace(",", "."))


class LineaTiempo(Flowable):
    """Eje horizontal con hitos numerados en su posición real en el tiempo (la leyenda va en una tabla)."""

    def __init__(self, hitos, ancho=UTIL):
        super().__init__()
        self.hitos = hitos                      # [(numero, datetime, color)]
        self.width = ancho
        self.height = 16 * mm

    def wrap(self, *_):
        return self.width, self.height

    def draw(self):
        c = self.canv
        y = 8 * mm
        x0, x1 = 5 * mm, self.width - 5 * mm
        c.setStrokeColor(BORDE)
        c.setLineWidth(2)
        c.line(x0, y, x1, y)
        horas = [t for _, t, _ in self.hitos if t]
        if not horas:
            return
        t0, t1 = min(horas), max(horas)
        rango = (t1 - t0).total_seconds()
        puntos, ocupadas = [], []
        for numero, t, color in self.hitos:
            if not t:
                continue
            x = x0 + ((t - t0).total_seconds() / rango) * (x1 - x0) if rango > 0 else (x0 + x1) / 2
            # si dos hitos caen casi en el mismo punto, el segundo se dibuja encima del eje
            nivel = sum(1 for o in ocupadas if abs(o - x) < 7 * mm)
            ocupadas.append(x)
            puntos.append((numero, x, y + nivel * 5.6 * mm, color))
        # primero las uniones con el eje y después los círculos, para que ninguna raya los tape
        c.setStrokeColor(BORDE)
        c.setLineWidth(0.8)
        for _, x, cy, _ in puntos:
            if cy > y:
                c.line(x, y, x, cy)
        for numero, x, cy, color in puntos:
            c.setFillColor(colors.HexColor(color))
            c.setStrokeColor(colors.white)
            c.setLineWidth(1.2)
            c.circle(x, cy, 2.6 * mm, stroke=1, fill=1)
            c.setFillColor(colors.white)
            c.setFont("Helvetica-Bold", 7.5)
            c.drawCentredString(x, cy - 0.95 * mm, str(numero))


def texto_plano(valor):
    """Para drawString (no admite marcado): solo la limpieza de caracteres, sin escapar."""
    if valor is None:
        return ""
    s = str(valor)
    for a, b in _SUSTITUIR.items():
        s = s.replace(a, b)
    return s.encode("cp1252", "replace").decode("cp1252")


# ---------------------------------------------------------------------------------------------- páginas
class _CanvasNumerado(rl_canvas.Canvas):
    """Canvas que conoce el total de páginas para escribir «Página X de Y»."""

    def __init__(self, *args, pie=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._paginas = []
        self._pie = pie or ""

    def showPage(self):
        self._paginas.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._paginas)
        for estado in self._paginas:
            self.__dict__.update(estado)
            self._dibujar_pie(total)
            super().showPage()
        super().save()

    def _dibujar_pie(self, total):
        self.setStrokeColor(BORDE)
        self.setLineWidth(0.6)
        self.line(MARGEN, 13 * mm, ANCHO - MARGEN, 13 * mm)
        self.setFont("Helvetica", 7.5)
        self.setFillColor(TENUE)
        self.drawString(MARGEN, 9 * mm, texto_plano(self._pie))
        self.drawRightString(ANCHO - MARGEN, 9 * mm, f"Página {self._pageNumber} de {total}")


def _portada(c, _doc, esc):
    """Banda superior de la primera página."""
    c.saveState()
    c.setFillColor(MARCA)
    c.rect(0, ALTO - 30 * mm, ANCHO, 30 * mm, stroke=0, fill=1)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 15)
    c.drawString(MARGEN, ALTO - 15 * mm, "PEGASO")
    c.setFont("Helvetica", 9.5)
    c.drawString(MARGEN, ALTO - 21 * mm, "Informe de escenario de prueba · Evaluación del prototipo")
    c.setFont("Helvetica", 8.5)
    c.drawRightString(ANCHO - MARGEN, ALTO - 15 * mm, texto_plano(f"Ejecución n.º {esc.get('escenario_id', '—')}"))
    c.drawRightString(ANCHO - MARGEN, ALTO - 21 * mm, "Direcciones internas seudonimizadas")
    c.restoreState()


def _siguientes(c, _doc, esc):
    """Cabecera discreta de las páginas siguientes."""
    c.saveState()
    c.setFillColor(MARCA)
    c.rect(0, ALTO - 4 * mm, ANCHO, 4 * mm, stroke=0, fill=1)
    c.setFont("Helvetica", 8)
    c.setFillColor(SUAVE)
    c.drawString(MARGEN, ALTO - 11 * mm, texto_plano(f"PEGASO · Escenario {esc.get('escenario') or '—'} · "
                                                    f"ejecución n.º {esc.get('escenario_id', '—')}"))
    c.restoreState()


# ---------------------------------------------------------------------------------------------- bloques
def _celda(texto_html, estilo):
    return Paragraph(texto_html, estilo)


def _veredicto(esc, st):
    detectada = bool(esc.get("detectada"))
    color, fondo = (OK, OK_BG) if detectada else (MAL, MAL_BG)
    color_hex = "#1a7f37" if detectada else "#b3261e"
    titulo = "Detectado" if detectada else "No detectado"
    nivel = esc.get("nivel_principal")
    if detectada:
        detalle = (f"PEGASO agrupó los eventos de la ejecución en "
                   f"<b>{esc.get('fragmentacion') or 0}</b> episodio(s). Episodio principal: "
                   f"<b>#{esc.get('episodio_principal')}</b>, prioridad <b>{texto(nombre_nivel(nivel))}</b>.")
    else:
        detalle = ("Ningún episodio contiene como evidencia base los eventos de la estación en la ventana "
                   "de la ejecución.")
    izq = [Paragraph(f'<font color="{color_hex}"><b>{titulo}</b></font>',
                     ParagraphStyle("v", parent=st["titulo"], fontSize=20, leading=24)),
           Spacer(1, 2 * mm), Paragraph(detalle, st["cuerpo"])]
    t = Table([[izq]], colWidths=[UTIL])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), fondo),
        ("LINEBEFORE", (0, 0), (0, -1), 4, color),
        ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    return t


def _metricas(esc, st):
    hasta_episodio = entre(esc.get("primer_evento"), esc.get("primer_episodio_creado"))
    datos = [
        (porcentaje(esc.get("completitud")), "Completitud", "eventos de la ejecución que entraron a un episodio"),
        (porcentaje(esc.get("pureza")), "Pureza", "del episodio principal, parte que es de la ejecución"),
        (str(esc.get("fragmentacion") if esc.get("fragmentacion") is not None else "—"), "Fragmentación",
         "episodios en que se repartió (1 = ideal)"),
        (duracion(hasta_episodio), "Hasta el episodio", "del primer evento a la creación del episodio"),
    ]
    celdas = [[Paragraph(texto(v), st["dato_num"]), Spacer(1, 1 * mm), Paragraph(f"<b>{texto(n)}</b>", st["dato_lbl"]),
               Paragraph(texto(d), ParagraphStyle("d", parent=st["dato_lbl"], textColor=TENUE, fontSize=7.2,
                                                  leading=9))] for v, n, d in datos]
    t = Table([celdas], colWidths=[UTIL / 4] * 4)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), FONDO),
        ("LINEAFTER", (0, 0), (-2, -1), 0.8, colors.white),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
    ]))
    return t


def _resumen(esc, st):
    desde, hasta = esc.get("desde"), esc.get("hasta")
    partes = [f"La ejecución del escenario <b>{texto(esc.get('escenario'))}</b> se registró de "
              f"<b>{texto(hora(desde))}</b> a <b>{texto(solo_hora(hasta))}</b> (hora de Ecuador, UTC-5"
              f"; {texto(duracion(entre(desde, hasta)))}) desde la estación "
              f"<b>{texto(esc.get('estaciones') or '—')}</b>."]
    total = esc.get("eventos_ejecucion") or 0
    if total:
        partes.append(f" En esa ventana PEGASO registró <b>{total}</b> evento(s) con origen en la estación; "
                      f"<b>{esc.get('eventos_en_episodios') or 0}</b> ({texto(porcentaje(esc.get('completitud')))}) "
                      f"entraron como evidencia principal a algún episodio.")
    else:
        partes.append(" En esa ventana no se registró ningún evento con origen en la estación: "
                      "las fuentes no vieron el tráfico (revisar la visibilidad del sensor para ese segmento).")
    if esc.get("origenes_total") and esc.get("origenes_total") > 1:
        partes.append(f" Se detectaron {esc.get('origenes_detectados') or 0} de {esc.get('origenes_total')} "
                      f"estaciones de origen ({texto(porcentaje(esc.get('proporcion_origenes_detectados')))}).")
    out = [Paragraph("".join(partes), st["cuerpo"])]
    if esc.get("nota"):
        out.append(Paragraph(f"<b>Nota de la ejecución:</b> {texto(esc.get('nota'))}", st["nota"]))
    return out


def _linea_tiempo(esc, st):
    inicio = esc.get("desde")
    hitos = [
        (1, "Inicio de la ventana de ejecución", esc.get("desde"), "#1f4e79"),
        (2, "Primer evento de la estación", esc.get("primer_evento"), "#2f6fb0"),
        (3, "Primer episodio creado", esc.get("primer_episodio_creado"), "#1a7f37"),
        (4, "Análisis de la IA terminado (episodio principal)", esc.get("analisis_ia_terminado"), "#6a4ea8"),
        (5, "Fin de la ventana de ejecución", esc.get("hasta"), "#56657f"),
    ]
    filas = [[_celda("<b>Hito</b>", st["celda_cab"]), _celda("<b>Hora (UTC-5)</b>", st["celda_cab"]),
              _celda("<b>Desde el inicio</b>", st["celda_cab"])]]
    for n, nombre, t, color in hitos:
        filas.append([
            _celda(f'<font color="{color}"><b>{n}</b></font>  {texto(nombre)}', st["celda"]),
            _celda(texto(hora(t)) if t else "<i>no ocurrió</i>", st["celda"]),
            _celda(texto(("+" + duracion(entre(inicio, t))) if t and inicio else "—"), st["celda"]),
        ])
    tabla = Table(filas, colWidths=[UTIL * 0.52, UTIL * 0.28, UTIL * 0.20])
    tabla.setStyle(TableStyle([
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, BORDE), ("LINEBELOW", (0, 1), (-1, -1), 0.4, FONDO),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 2),
    ]))
    return [LineaTiempo([(n, t, color) for n, _, t, color in hitos]), Spacer(1, 2 * mm), tabla]


def _tabla_episodios(episodios, principal, st):
    cab = ["Episodio", "Prioridad", "Eventos de la ejecución", "Evidencias base", "Reglas", "Primero → último"]
    filas = [[_celda(f"<b>{texto(h)}</b>", st["celda_cab"]) for h in cab]]
    estilo = [
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, BORDE), ("LINEBELOW", (0, 1), (-1, -1), 0.4, FONDO),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ]
    for i, ep in enumerate(episodios, start=1):
        p = ep.get("prioridad") or None
        fg, bg = PRIO.get(p, ("#6b7a92", "#eef2f8"))
        reglas = ", ".join(r for r in (ep.get("reglas") or "").split(",") if r) or "—"
        marca = " (principal)" if ep.get("episodio") == principal else ""
        filas.append([
            _celda(f"<b>#{ep.get('episodio')}</b>{texto(marca)}<br/><font color='#8696b0'>{texto(ep.get('equipo') or '')}</font>",
                   st["celda"]),
            _celda(f'<font color="{fg}"><b>{texto(nombre_nivel(p))}</b></font>', st["celda"]),
            _celda(str(ep.get("eventos_ejecucion") or 0), st["celda"]),
            _celda(str(ep.get("evidencias_base") if ep.get("evidencias_base") is not None else "—"), st["celda"]),
            _celda(texto(reglas), st["celda"]),
            _celda(f"{texto(solo_hora(ep.get('primero')))} → {texto(solo_hora(ep.get('ultimo')))}".replace("→", "-&gt;"),
                   st["celda"]),
        ])
        estilo.append(("BACKGROUND", (1, i), (1, i), colors.HexColor(bg)))
    t = Table(filas, colWidths=[UTIL * w for w in (0.15, 0.20, 0.15, 0.12, 0.16, 0.22)], repeatRows=1)
    t.setStyle(TableStyle(estilo))
    return t


def _reglas_explicadas(episodios, st):
    codigos = sorted({r for ep in episodios for r in (ep.get("reglas") or "").split(",") if r})
    out = []
    for cod in codigos:
        nombre, explicacion = glosario.REGLAS.get(cod, (cod, ""))
        out.append(Paragraph(f"<b>{texto(cod)} · {texto(nombre)}.</b> {texto(explicacion)}", st["vineta"],
                             bulletText="•"))
    return out


def bloque_analisis(n, st, extra=None):
    """Dibuja el análisis de la IA ya normalizado (analisis_ia.normalizar): mismo bloque en todos los informes.

    n      dict normalizado (resumen, valoracion, por_que, cronologia, hipotesis, que_revisar, acciones, tecnica,
           falta, confianza) o None
    extra  lista de textos para la línea final (p. ej. «revisión del analista: Aprobada»)
    """
    out = []
    for titulo, clave in (("Resumen", "resumen"), ("Valoración", "valoracion"), ("Por qué esta prioridad", "por_que")):
        if n.get(clave):
            out.append(Paragraph(f"<b>{texto(titulo)}.</b> {texto(n[clave])}", st["cuerpo"]))
    for titulo, clave in (("Qué pasó, en orden", "cronologia"), ("Hipótesis (posibilidades, no conclusiones)", "hipotesis"),
                          ("Qué revisar", "que_revisar"),
                          ("Acciones recomendadas (sugerencias que requieren aprobación)", "acciones"),
                          ("Falta información / limitaciones", "falta")):
        items = n.get(clave) or []
        if items:
            out.append(Paragraph(f"<b>{texto(titulo)}.</b>", st["cuerpo"]))
            out += [Paragraph(texto(x), st["vineta"], bulletText="•") for x in items[:8]]
    if n.get("tecnica"):
        out.append(Paragraph(f"<b>Técnica MITRE ATT&amp;CK (hipótesis).</b> {texto(n['tecnica'])}", st["cuerpo"]))
    linea = []
    if n.get("confianza"):
        linea.append(f"confianza del análisis: <b>{texto(n['confianza'])}</b> (no es probabilidad de ataque)")
    linea += extra or []
    if linea:
        frase = " · ".join(linea)
        out.append(Paragraph(frase[0].upper() + frase[1:], st["cuerpo"]))
    out.append(Paragraph("La IA explica, no decide: la prioridad la calcula la política determinista y toda "
                         "evaluación requiere revisión humana.", st["nota"]))
    return out


def _analisis(analisis, principal, st):
    if not analisis:
        return [Paragraph(f"El episodio principal (#{principal}) no tiene un análisis de la IA terminado."
                          if principal else "No hay episodio principal, así que no hay análisis de la IA.",
                          st["cuerpo"])]
    return bloque_analisis(analisis, st)


# ---------------------------------------------------------------------------------------------- informe
def construir_pdf_escenario(esc, episodios, analisis=None, generado=None, autor=""):
    """Devuelve los bytes del PDF de una ejecución de escenario.

    esc        fila de portal.escenarios (dict)
    episodios  filas de portal.escenario_episodios de esa ejecución (lista de dict)
    analisis   fila de portal.analisis_anon del episodio principal (dict) o None
    """
    generado = generado or dt.datetime.now(dt.timezone.utc)
    st = _estilos()
    principal = esc.get("episodio_principal")
    episodios = sorted(episodios or [], key=lambda e: (-(e.get("eventos_ejecucion") or 0), e.get("episodio") or 0))

    historia = [
        Paragraph(f"Escenario {texto(esc.get('escenario') or '—')}", st["titulo"]),
        Paragraph(f"Ejecución del {texto(hora(esc.get('desde'), segundos=False))} (hora de Ecuador) · "
                  f"estación {texto(esc.get('estaciones') or '—')}", st["subtitulo"]),
        Spacer(1, 6 * mm),
        _veredicto(esc, st),
        Spacer(1, 4 * mm),
        _metricas(esc, st),
        Paragraph("1. Qué ocurrió", st["h2"]),
        *_resumen(esc, st),
        KeepTogether([Paragraph("2. Qué vio cada fuente", st["h2"]),
                      Paragraph("Eventos con origen en la estación dentro de la ventana de la ejecución, por fuente.",
                                st["nota"]),
                      Spacer(1, 2 * mm),
                      BarrasFuentes([(nombre, int(esc.get(clave) or 0), color) for nombre, clave, color in FUENTES])]),
        KeepTogether([Paragraph("3. Línea de tiempo", st["h2"]), *_linea_tiempo(esc, st)]),
        Paragraph("4. Episodios generados", st["h2"]),
    ]
    if episodios:
        historia += [_tabla_episodios(episodios, principal, st), Spacer(1, 1.5 * mm),
                     Paragraph("(principal) = el episodio que reúne más eventos de la ejecución. Equipos seudonimizados.",
                               st["nota"])]
        reglas = _reglas_explicadas(episodios, st)
        if reglas:
            historia += [Paragraph("Reglas de prioridad aplicadas", ParagraphStyle("h3", parent=st["cuerpo"],
                                                                                 fontName="Helvetica-Bold",
                                                                                 spaceBefore=6)), *reglas]
    else:
        historia.append(Paragraph("La ejecución no generó ningún episodio.", st["cuerpo"]))
    historia += [Paragraph("5. Análisis de la IA del episodio principal", st["h2"]), *_analisis(analisis, principal, st),
                 Paragraph("6. Cómo leer las métricas", st["h2"])]
    for nombre, definicion in (
            ("Detectado", "al menos un episodio contiene como evidencia principal eventos de la ejecución."),
            ("Completitud", "eventos de la ejecución que entraron a algún episodio, sobre el total de eventos de la ejecución."),
            ("Pureza", "del episodio principal, qué parte de su evidencia principal procede de la ejecución."),
            ("Fragmentación", "en cuántos episodios distintos se repartió la ejecución; 1 es lo ideal."),
            ("Hasta el episodio", "tiempo entre el primer evento de la estación y la creación del primer episodio "
                                  "(incluye la latencia del pipeline).")):
        historia.append(Paragraph(f"<b>{texto(nombre)}:</b> {texto(definicion)}", st["vineta"], bulletText="•"))
    historia.append(Spacer(1, 3 * mm))
    historia.append(Paragraph("Métricas calculadas con la misma lógica que el extractor de escenarios "
                              "(deploy/eval/escenarios/extraer.sql) sobre la ventana registrada en "
                              "eval_scenario_windows. Prioridad de la política determinista v1.", st["nota"]))

    pie = (f"PEGASO · Escenario {esc.get('escenario') or '—'} · generado el "
           f"{hora(generado, segundos=False)} (UTC-5)" + (f" por {autor}" if autor else ""))
    buf = io.BytesIO()
    doc = BaseDocTemplate(buf, pagesize=A4, leftMargin=MARGEN, rightMargin=MARGEN, topMargin=20 * mm,
                          bottomMargin=20 * mm, title=f"PEGASO - Escenario {esc.get('escenario') or ''}",
                          author="PEGASO", subject="Informe de escenario de prueba")
    abajo = 20 * mm
    # La primera página deja sitio a la banda de portada; las siguientes, solo a la cabecera discreta.
    primera = Frame(MARGEN, abajo, UTIL, ALTO - 38 * mm - abajo, id="primera", leftPadding=0, rightPadding=0,
                    topPadding=0, bottomPadding=0)
    resto = Frame(MARGEN, abajo, UTIL, ALTO - 17 * mm - abajo, id="resto", leftPadding=0, rightPadding=0,
                  topPadding=0, bottomPadding=0)
    doc.addPageTemplates([
        PageTemplate(id="portada", frames=[primera], onPage=lambda c, d: _portada(c, d, esc),
                     autoNextPageTemplate="siguientes"),
        PageTemplate(id="siguientes", frames=[resto], onPage=lambda c, d: _siguientes(c, d, esc)),
    ])
    doc.build(historia, canvasmaker=lambda *a, **k: _CanvasNumerado(*a, pie=pie, **k))
    return buf.getvalue()
