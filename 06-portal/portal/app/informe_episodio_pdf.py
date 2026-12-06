"""Informe individual de un episodio en PDF, con otra perspectiva que la ficha del portal.

La ficha del portal es para trabajar (todas las tablas). Este informe cuenta el episodio para leerlo de un vistazo:
portada con la prioridad y qué hacer, línea de tiempo por fuente (cada evento como un punto), la cadena
Evidencia -> Reglas -> Prioridad, la evidencia clave, lo que dice la IA, los casos parecidos y las decisiones.

Dos modos (los elige el botón del portal):
  - normal: con las IP y el nombre del equipo, para uso interno;
  - seudonimizado: el portal pasa los datos ya anonimizados (anonimizador.py); aquí solo cambian los avisos.
Solo presenta: no consulta la base ni decide nada. Comparte paleta, tipografía y paginación con informe_pdf.py.
"""
import datetime as dt
import io
from collections import Counter

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (BaseDocTemplate, Flowable, Frame, KeepTogether, PageTemplate, Paragraph, Spacer,
                                Table, TableStyle)

from . import glosario
from .informe_pdf import (ALTO, ANCHO, BORDE, FONDO, MARCA, MARGEN, PRIO, SUAVE, TENUE, TEXTO, UTIL,
                          _CanvasNumerado, _estilos, bloque_analisis, duracion, entre, hora, lista, nombre_nivel, solo_hora, texto,
                          texto_plano)

# Carriles de la línea de tiempo: (etiqueta, fuentes que caen en él, color)
CARRILES = [
    ("FortiGate", ("FortiGate",), "#1f4e79"),
    ("Suricata (IDS)", ("Suricata",), "#2f6fb0"),
    ("Zeek", ("Zeek",), "#5b8fc9"),
    ("Anomalías (Isolation Forest)", ("Isolation Forest",), "#6a4ea8"),
    ("Inteligencia de amenazas", ("Destination Discovery",), "#b06a10"),
    ("Otras fuentes", (), "#8696b0"),
]
ORDEN_NIVEL = {"P4": 4, "P3": 3, "P2": 2, "P1": 1, "P0": 0}
CRITICIDAD = {"low": "baja", "medium": "media", "high": "alta", "critical": "crítica"}
TIPOS_DECISION = {"estado_caso": "Estado del caso", "conclusion": "Conclusión", "revision_ia": "Revisión de la IA",
                  "decision_vinculo": "Decisión sobre una evidencia", "decision_relacion": "Decisión sobre una relación",
                  "accion": "Acción tomada"}


def carril_de(ev):
    if ev.get("clase") == "behavioral_anomaly":
        return "Anomalías (Isolation Forest)"
    for nombre, fuentes, _ in CARRILES:
        if ev.get("fuente") in fuentes:
            return nombre
    return "Otras fuentes"


def que_se_vio(ev):
    """La firma (o el virus, o la anomalía) y, si lo hay, el dominio consultado: lo más útil para entender el evento."""
    partes = []
    for clave, prefijo in (("firma", ""), ("virus", "virus "), ("anomalia", "anomalía, puntuación ")):
        if ev.get(clave):
            partes.append(f"{prefijo}{ev[clave]}")
            break
    if ev.get("dominio"):
        partes.append(f"dominio {ev['dominio']}")
    return " · ".join(partes) or ev.get("clase") or "evento"


def extremo(ip, puerto):
    if not ip:
        return "—"
    return f"{ip}:{puerto}" if puerto not in (None, "") else str(ip)


# ---------------------------------------------------------------------------------------------- dibujos
class CarrilesFuentes(Flowable):
    """Línea de tiempo con un carril por fuente: cada evento es un punto (lleno = principal, hueco = contexto)."""

    MAX_PUNTOS = 400   # por carril; si hay más, se dibuja una muestra regular (el total se indica a la derecha)

    def __init__(self, evidencia, ancho=UTIL):
        super().__init__()
        self.width = ancho
        con_hora = [e for e in evidencia if e.get("hora")]
        presentes = {carril_de(e) for e in con_hora}
        self.carriles = [(n, c) for n, _, c in CARRILES if n in presentes]
        self.eventos = con_hora
        self.alto_carril = 8 * mm
        self.height = max(1, len(self.carriles)) * self.alto_carril + 11 * mm

    def wrap(self, *_):
        return self.width, self.height

    def draw(self):
        c = self.canv
        etq, cuenta = 47 * mm, 18 * mm
        x0, x1 = etq + 3 * mm, self.width - cuenta
        base_y = 9 * mm
        if not self.eventos:
            c.setFont("Helvetica", 9)
            c.setFillColor(TENUE)
            c.drawString(0, base_y, "No hay eventos con hora en este episodio.")
            return
        t0 = min(e["hora"] for e in self.eventos)
        t1 = max(e["hora"] for e in self.eventos)
        rango = (t1 - t0).total_seconds()

        def x_de(t):
            return x0 + ((t - t0).total_seconds() / rango) * (x1 - x0) if rango > 0 else (x0 + x1) / 2

        for i, (nombre, color) in enumerate(self.carriles):
            y = base_y + (len(self.carriles) - 1 - i) * self.alto_carril + self.alto_carril / 2
            c.setFillColor(FONDO)
            c.roundRect(x0 - 2 * mm, y - 2.6 * mm, (x1 - x0) + 4 * mm, 5.2 * mm, 2.6 * mm, stroke=0, fill=1)
            c.setFillColor(TEXTO)
            c.setFont("Helvetica", 8.5)
            c.drawString(0, y - 1.1 * mm, texto_plano(nombre))
            del_carril = [e for e in self.eventos if carril_de(e) == nombre]
            muestra = del_carril if len(del_carril) <= self.MAX_PUNTOS else \
                del_carril[::max(1, len(del_carril) // self.MAX_PUNTOS)]
            col = colors.HexColor(color)
            # primero el contexto (huecos) y encima la evidencia principal (llenos)
            for papel_base in (False, True):
                for e in muestra:
                    if (e.get("papel") == "base") != papel_base:
                        continue
                    x = x_de(e["hora"])
                    if papel_base:
                        c.setFillColor(col)
                        c.setStrokeColor(colors.white)
                        c.setLineWidth(0.5)
                        c.circle(x, y, 1.45 * mm, stroke=1, fill=1)
                    else:
                        c.setFillColor(colors.white)
                        c.setStrokeColor(col)
                        c.setLineWidth(0.8)
                        c.circle(x, y, 1.2 * mm, stroke=1, fill=1)
            n_base = sum(1 for e in del_carril if e.get("papel") == "base")
            c.setFillColor(TEXTO)
            c.setFont("Helvetica-Bold", 8.5)
            c.drawRightString(self.width, y - 1.1 * mm, f"{len(del_carril)}")
            c.setFont("Helvetica", 7)
            c.setFillColor(TENUE)
            c.drawRightString(self.width, y - 4.2 * mm, f"{n_base} princ.")
        # eje de tiempo
        c.setStrokeColor(BORDE)
        c.setLineWidth(0.8)
        c.line(x0, base_y - 2 * mm, x1, base_y - 2 * mm)
        c.setFont("Helvetica", 7.5)
        c.setFillColor(SUAVE)
        mismo_dia = t0.date() == t1.date()
        fmt = (lambda t: solo_hora(t)) if mismo_dia else (lambda t: hora(t, segundos=False))
        c.drawString(x0 - 2 * mm, base_y - 6 * mm, texto_plano(fmt(t0)))
        if rango > 0:
            c.drawRightString(x1 + 2 * mm, base_y - 6 * mm, texto_plano(fmt(t1)))
            c.drawCentredString((x0 + x1) / 2, base_y - 6 * mm, texto_plano(f"duración {duracion(rango)}"))


class CadenaDecision(Flowable):
    """Evidencia -> Reglas -> Prioridad: tres cajas unidas por flechas."""

    def __init__(self, cajas, color_final, fondo_final, ancho=UTIL):
        super().__init__()
        self.cajas = cajas            # [(titulo, linea_grande, linea_pequeña)]
        self.color_final = colors.HexColor(color_final)
        self.fondo_final = colors.HexColor(fondo_final)
        self.width = ancho
        self.height = 25 * mm

    def wrap(self, *_):
        return self.width, self.height

    def draw(self):
        c = self.canv
        flecha = 9 * mm
        w = (self.width - 2 * flecha) / 3
        h = self.height - 2 * mm
        for i, (titulo, grande, pequena) in enumerate(self.cajas):
            x = i * (w + flecha)
            final = i == len(self.cajas) - 1
            c.setFillColor(self.fondo_final if final else FONDO)
            c.setStrokeColor(self.color_final if final else BORDE)
            c.setLineWidth(1.4 if final else 0.8)
            c.roundRect(x, 1 * mm, w, h, 3 * mm, stroke=1, fill=1)
            c.setFillColor(SUAVE)
            c.setFont("Helvetica", 7.8)
            c.drawString(x + 4 * mm, h - 4 * mm, texto_plano(titulo))
            c.setFillColor(self.color_final if final else TEXTO)
            c.setFont("Helvetica-Bold", 13 if final else 11.5)
            c.drawString(x + 4 * mm, h - 11.5 * mm, texto_plano(_recortar(grande, 26)))
            c.setFillColor(SUAVE)
            c.setFont("Helvetica", 7.8)
            c.drawString(x + 4 * mm, 5 * mm, texto_plano(_recortar(pequena, 40)))
            if not final:
                ax = x + w + 1.5 * mm
                ay = 1 * mm + h / 2
                c.setStrokeColor(TENUE)
                c.setFillColor(TENUE)
                c.setLineWidth(1.2)
                c.line(ax, ay, ax + flecha - 4 * mm, ay)
                p = c.beginPath()
                p.moveTo(ax + flecha - 3 * mm, ay)
                p.lineTo(ax + flecha - 5 * mm, ay + 1.6 * mm)
                p.lineTo(ax + flecha - 5 * mm, ay - 1.6 * mm)
                p.close()
                c.drawPath(p, stroke=0, fill=1)


def _recortar(s, n):
    s = str(s or "")
    return s if len(s) <= n else s[: n - 1] + "…"


# ---------------------------------------------------------------------------------------------- páginas
def _banda(c, ep, seud):
    c.saveState()
    c.setFillColor(MARCA)
    c.rect(0, ALTO - 30 * mm, ANCHO, 30 * mm, stroke=0, fill=1)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 15)
    c.drawString(MARGEN, ALTO - 15 * mm, "PEGASO")
    c.setFont("Helvetica", 9.5)
    c.drawString(MARGEN, ALTO - 21 * mm, "Informe individual de episodio")
    c.setFont("Helvetica", 8.5)
    c.drawRightString(ANCHO - MARGEN, ALTO - 15 * mm, texto_plano(f"Episodio #{ep.get('episodio')}"))
    c.drawRightString(ANCHO - MARGEN, ALTO - 21 * mm,
                      "Direcciones internas seudonimizadas" if seud else "Uso interno · contiene direcciones internas")
    c.restoreState()


def _cabecera(c, ep, seud):
    c.saveState()
    c.setFillColor(MARCA)
    c.rect(0, ALTO - 4 * mm, ANCHO, 4 * mm, stroke=0, fill=1)
    c.setFont("Helvetica", 8)
    c.setFillColor(SUAVE)
    c.drawString(MARGEN, ALTO - 11 * mm, texto_plano(f"PEGASO · Episodio #{ep.get('episodio')}"
                                                    + (" · seudonimizado" if seud else " · uso interno")))
    c.restoreState()


# ---------------------------------------------------------------------------------------------- bloques
def _portada(ep, st, etq):
    p = ep.get("prioridad")
    fg, bg = PRIO.get(p, ("#6b7a92", "#eef2f8"))
    nombre, significado, hacer = glosario.NIVELES.get(p, ("sin evaluar", "Este episodio todavía no tiene una evaluación "
                                                          "de prioridad.", "Esperar a la evaluación"))
    grande = ParagraphStyle("prio", parent=st["titulo"], fontSize=26, leading=30, textColor=colors.HexColor(fg))
    izq = [Paragraph(texto(f"{p} · {nombre}" if p else "Sin evaluar"), grande),
           Paragraph("Prioridad calculada por la política determinista v1", st["nota"])]
    der = [Paragraph(f"<b>Qué significa.</b> {texto(significado)}", st["cuerpo"]),
           Paragraph(f"<b>Qué hacer.</b> {texto(hacer)}.", st["cuerpo"])]
    estado = [f"Estado del caso: <b>{texto(etq['estado'].get(ep.get('estado_caso') or 'open', ep.get('estado_caso') or 'Abierto'))}</b>"]
    if ep.get("ultima_conclusion"):
        estado.append(f"última conclusión: <b>{texto(etq['conclusion'].get(ep['ultima_conclusion'], ep['ultima_conclusion']))}</b>")
    if ep.get("disposicion") == "actividad_autorizada":
        estado.append("<b>actividad autorizada</b> (prueba o ejercicio)")
    der.append(Paragraph(" · ".join(estado), st["nota"]))
    t = Table([[izq, der]], colWidths=[UTIL * 0.38, UTIL * 0.62])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)),
        ("LINEBEFORE", (0, 0), (0, -1), 5, colors.HexColor(fg)),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    return t


def _cifras(ep, evidencia, st):
    fuentes = {carril_de(e) for e in evidencia}
    datos = [(str(ep.get("eventos") or len(evidencia)), "Eventos", "todo lo que reúne el episodio"),
             (str(ep.get("base") if ep.get("base") is not None else sum(1 for e in evidencia if e.get("papel") == "base")),
              "Evidencia principal", "la que decide la prioridad"),
             (str(len(fuentes)), "Fuentes", ", ".join(sorted(fuentes)) or "—"),
             (duracion(entre(ep.get("primero"), ep.get("ultimo"))), "Duración", "del primer al último evento")]
    celdas = [[Paragraph(texto(v), st["dato_num"]), Spacer(1, 1 * mm), Paragraph(f"<b>{texto(n)}</b>", st["dato_lbl"]),
               Paragraph(texto(d), ParagraphStyle("d", parent=st["dato_lbl"], textColor=TENUE, fontSize=7.2, leading=9))]
              for v, n, d in datos]
    t = Table([celdas], colWidths=[UTIL / 4] * 4)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), FONDO), ("LINEAFTER", (0, 0), (-2, -1), 0.8, colors.white),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
    ]))
    return t


def _que_paso(ep, evidencia, st):
    out = []
    if ep.get("resumen"):
        out.append(Paragraph(texto(ep["resumen"]), st["cuerpo"]))
    por_carril = Counter(carril_de(e) for e in evidencia)
    if por_carril:
        partes = ", ".join(f"{n} de {c}" for c, n in por_carril.most_common())
        out.append(Paragraph(f"Entre <b>{texto(hora(ep.get('primero')))}</b> y <b>{texto(solo_hora(ep.get('ultimo')))}</b> "
                             f"(hora de Ecuador) PEGASO reunió en este episodio {texto(partes)}.", st["cuerpo"]))
    return out


def _cadena(ep, evidencia, catalogo):
    por_fuente = Counter(carril_de(e) for e in evidencia if e.get("papel") == "base") or Counter(carril_de(e) for e in evidencia)
    n_base = sum(por_fuente.values())
    detalle_ev = " · ".join(f"{c.split(' (')[0]} {n}" for c, n in por_fuente.most_common(3))
    reglas = [r for r in (ep.get("reglas") or "").split(",") if r]
    niveles = [catalogo.get(r, {}).get("nivel") for r in reglas]
    alto = max((n for n in niveles if n in ORDEN_NIVEL), key=lambda n: ORDEN_NIVEL[n], default=None)
    p = ep.get("prioridad")
    fg, bg = PRIO.get(p, ("#6b7a92", "#eef2f8"))
    return CadenaDecision([
        ("Evidencia principal", f"{n_base} evento(s)", detalle_ev or "sin evidencia principal"),
        ("Reglas aplicadas", " · ".join(reglas) or "ninguna", f"nivel más alto que aportan: {alto}" if alto else "sin nivel"),
        ("Prioridad final", nombre_nivel(p), "manda la evidencia más grave (E1)"),
    ], fg, bg)


def _tabla_reglas(ep, evidencia, catalogo, st):
    reglas = [r for r in (ep.get("reglas") or "").split(",") if r]
    if not reglas:
        return [Paragraph("El episodio no tiene reglas guardadas.", st["cuerpo"])]
    usos = Counter(e.get("regla") for e in evidencia if e.get("regla"))
    filas = [[Paragraph(f"<b>{texto(h)}</b>", st["celda_cab"]) for h in ("Regla", "Qué significa", "Nivel", "Eventos")]]
    estilo = [("LINEBELOW", (0, 0), (-1, 0), 0.8, BORDE), ("LINEBELOW", (0, 1), (-1, -1), 0.4, FONDO),
              ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 4),
              ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("LEFTPADDING", (0, 0), (-1, -1), 3)]
    for i, r in enumerate(reglas, start=1):
        nombre, explicacion = glosario.REGLAS.get(r, (r, catalogo.get(r, {}).get("descripcion") or ""))
        nivel = catalogo.get(r, {}).get("nivel")
        fg, bg = PRIO.get(nivel, ("#56657f", "#ffffff"))
        filas.append([Paragraph(f"<b>{texto(r)}</b> · {texto(nombre)}", st["celda"]),
                      Paragraph(texto(explicacion), st["celda"]),
                      Paragraph(f'<font color="{fg}"><b>{texto(nivel or "—")}</b></font>', st["celda"]),
                      Paragraph(str(usos.get(r, 0) or "—"), st["celda"])])
        if nivel and nivel == ep.get("prioridad"):
            estilo.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor(bg)))
    t = Table(filas, colWidths=[UTIL * w for w in (0.27, 0.53, 0.10, 0.10)], repeatRows=1)
    t.setStyle(TableStyle(estilo))
    return [t, Spacer(1, 1.5 * mm),
            Paragraph("Resaltada: la regla cuyo nivel coincide con la prioridad final. «Eventos»: evidencias a las que se "
                      "aplicó esa regla (las reglas de agregación o de activo se aplican al episodio entero).", st["nota"])]


def _evidencia_clave(evidencia, st, maximo=12):
    base = [e for e in evidencia if e.get("papel") == "base"] or list(evidencia)
    base.sort(key=lambda e: (-ORDEN_NIVEL.get(e.get("nivel"), -1), e.get("hora") or dt.datetime.max.replace(tzinfo=dt.timezone.utc)))
    filas = [[Paragraph(f"<b>{texto(h)}</b>", st["celda_cab"]) for h in ("Hora", "Fuente", "Qué se vio", "Origen -> destino", "Nivel")]]
    estilo = [("LINEBELOW", (0, 0), (-1, 0), 0.8, BORDE), ("LINEBELOW", (0, 1), (-1, -1), 0.4, FONDO),
              ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3),
              ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("LEFTPADDING", (0, 0), (-1, -1), 3)]
    for e in base[:maximo]:
        fg, _ = PRIO.get(e.get("nivel"), ("#56657f", ""))
        filas.append([Paragraph(texto(solo_hora(e.get("hora"))), st["celda"]),
                      Paragraph(texto(carril_de(e).split(" (")[0]), st["celda"]),
                      Paragraph(texto(_recortar(que_se_vio(e), 110)), st["celda"]),
                      Paragraph(texto(f"{extremo(e.get('origen_ip'), e.get('origen_puerto'))} -> "
                                      f"{extremo(e.get('destino_ip'), e.get('destino_puerto'))}"), st["celda"]),
                      Paragraph(f'<font color="{fg}"><b>{texto(e.get("nivel") or "—")}</b></font>', st["celda"])])
    t = Table(filas, colWidths=[UTIL * w for w in (0.11, 0.13, 0.40, 0.28, 0.08)], repeatRows=1)
    t.setStyle(TableStyle(estilo))
    out = [t]
    if len(base) > maximo:
        out.append(Paragraph(f"Se muestran {maximo} de {len(base)} evidencias, de la más grave a la menos grave. "
                             "El resto está en la ficha del episodio en el portal.", st["nota"]))
    return out


def _ia(ia, st):
    if not ia:
        return [Paragraph("El episodio no tiene un análisis de la IA terminado.", st["cuerpo"])]
    extra = [f"revisión del analista: <b>{texto(ia['revision'])}</b>"] if ia.get("revision") else []
    return bloque_analisis(ia, st, extra)


def _casos(casos, st):
    if not casos:
        return [Paragraph("La IA no recuperó casos parecidos con decisión del analista para este episodio.", st["cuerpo"])]
    filas = [[Paragraph(f"<b>{texto(h)}</b>", st["celda_cab"]) for h in ("Caso", "Parecido", "Prioridad", "Qué concluyó el analista", "Citado por la IA")]]
    for k in casos[:5]:
        punt = k.get("puntaje")
        filas.append([Paragraph(f"<b>#{k.get('caso')}</b>", st["celda"]),
                      Paragraph(texto(f"{float(punt) * 100:.0f} %" if punt is not None else "—"), st["celda"]),
                      Paragraph(texto(nombre_nivel(k.get("caso_prioridad"))), st["celda"]),
                      Paragraph(texto(_recortar(k.get("caso_conclusion") or "—", 120)), st["celda"]),
                      Paragraph("Sí" if k.get("citado") else "—", st["celda"])])
    t = Table(filas, colWidths=[UTIL * w for w in (0.10, 0.12, 0.18, 0.44, 0.16)], repeatRows=1)
    t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 0.8, BORDE), ("LINEBELOW", (0, 1), (-1, -1), 0.4, FONDO),
                           ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("LEFTPADDING", (0, 0), (-1, -1), 3)]))
    return [t, Spacer(1, 1.5 * mm), Paragraph("Razonamiento basado en casos: episodios anteriores con decisión del analista "
                                              "que se parecen a este (reglas, firmas, puertos, anomalía, prioridad y tipo "
                                              "de activo).", st["nota"])]


def _decisiones(decisiones, etq, st):
    if not decisiones:
        return [Paragraph("Todavía no hay decisiones del analista sobre este episodio.", st["cuerpo"])]
    out = []
    for d in decisiones:
        tipo = TIPOS_DECISION.get(d.get("tipo"), d.get("tipo") or "")
        que = d.get("que") or ""
        if d.get("tipo") == "estado_caso":
            que = etq["estado"].get(que, que)
        elif d.get("tipo") == "conclusion":
            que = etq["conclusion"].get(que, que)
        linea = f"<b>{texto(hora(d.get('cuando'), segundos=False))}</b> · {texto(tipo)}: <b>{texto(que)}</b>"
        if d.get("quien"):
            linea += f" · {texto(d['quien'])}"
        if d.get("detalle"):
            linea += f'<br/><font color="#56657f">{texto(_recortar(d["detalle"], 300))}</font>'
        out.append(Paragraph(linea, st["vineta"], bulletText="•"))
    return out


# ---------------------------------------------------------------------------------------------- informe
def construir_pdf_episodio(datos, seudonimizado=False, generado=None, autor=""):
    """Bytes del PDF del episodio.

    datos: {"ep": fila de portal.episodios, "evidencia": filas de portal.episodio_evidencia, "catalogo": {regla:
    {"nivel", "descripcion"}}, "ia": análisis o None, "casos": casos parecidos, "decisiones": historial + acciones,
    "etiquetas": {"estado": {...}, "conclusion": {...}}}. En el modo seudonimizado, los datos ya llegan anonimizados.
    """
    generado = generado or dt.datetime.now(dt.timezone.utc)
    st = _estilos()
    ep = datos["ep"]
    evidencia = datos.get("evidencia") or []
    catalogo = datos.get("catalogo") or {}
    etq = datos.get("etiquetas") or {"estado": {}, "conclusion": {}}

    equipo = ep.get("host") or "—"
    if ep.get("nombre_activo"):
        equipo += f" ({ep['nombre_activo']})"
    sub = [f"Equipo <b>{texto(equipo)}</b>"]
    if ep.get("criticidad_activo"):
        sub.append(f"criticidad del activo: {texto(CRITICIDAD.get(ep['criticidad_activo'], ep['criticidad_activo']))}")
    sub.append(f"{texto(hora(ep.get('primero'), segundos=False))} – {texto(solo_hora(ep.get('ultimo')))} (hora de Ecuador)")

    h3 = ParagraphStyle("h3", parent=st["cuerpo"], fontName="Helvetica-Bold", spaceBefore=4)
    historia = [
        Paragraph(f"Episodio #{texto(ep.get('episodio'))}", st["titulo"]),
        Paragraph(" · ".join(sub), st["subtitulo"]),
        Spacer(1, 6 * mm),
        _portada(ep, st, etq),
        Spacer(1, 4 * mm),
        _cifras(ep, evidencia, st),
        Paragraph("1. Qué pasó", st["h2"]),
        *_que_paso(ep, evidencia, st),
        KeepTogether([Paragraph("2. Línea de tiempo por fuente", st["h2"]),
                      Paragraph("Cada punto es un evento en su momento: <b>lleno</b> = evidencia principal (decide la "
                                "prioridad), <b>hueco</b> = contexto. A la derecha, el total por fuente.", st["nota"]),
                      Spacer(1, 2 * mm), CarrilesFuentes(evidencia)]),
        KeepTogether([Paragraph("3. Cómo se decidió la prioridad", st["h2"]), _cadena(ep, evidencia, catalogo),
                      Spacer(1, 3 * mm), Paragraph("Reglas aplicadas", h3)]),
        *_tabla_reglas(ep, evidencia, catalogo, st),
        Paragraph("4. Evidencia clave", st["h2"]),
        *_evidencia_clave(evidencia, st),
        Paragraph("5. Qué dice la IA", st["h2"]),
        *_ia(datos.get("ia"), st),
        Paragraph("6. Casos parecidos", st["h2"]),
        *_casos(datos.get("casos") or [], st),
        Paragraph("7. Decisiones del analista", st["h2"]),
        *_decisiones(datos.get("decisiones") or [], etq, st),
        Spacer(1, 4 * mm),
        Paragraph(("Informe seudonimizado: las direcciones internas se sustituyeron por su seudónimo y los dominios "
                   "internos por «dominio-interno»; no incluye el nombre del equipo." if seudonimizado else
                   "Uso interno: el informe contiene direcciones y nombres de equipos de la red. Para compartirlo o "
                   "incluirlo en un documento, usa la versión seudonimizada.") +
                  " Horas de Ecuador (UTC-5). Prioridad de la política determinista v1.", st["nota"]),
    ]

    pie = (f"PEGASO · Episodio #{ep.get('episodio')} · {'seudonimizado' if seudonimizado else 'uso interno'} · "
           f"generado el {hora(generado, segundos=False)} (UTC-5)" + (f" por {autor}" if autor else ""))
    buf = io.BytesIO()
    doc = BaseDocTemplate(buf, pagesize=(ANCHO, ALTO), leftMargin=MARGEN, rightMargin=MARGEN, topMargin=20 * mm,
                          bottomMargin=20 * mm, title=f"PEGASO - Episodio {ep.get('episodio')}", author="PEGASO",
                          subject="Informe individual de episodio")
    abajo = 20 * mm
    primera = Frame(MARGEN, abajo, UTIL, ALTO - 38 * mm - abajo, id="primera", leftPadding=0, rightPadding=0,
                    topPadding=0, bottomPadding=0)
    resto = Frame(MARGEN, abajo, UTIL, ALTO - 17 * mm - abajo, id="resto", leftPadding=0, rightPadding=0,
                  topPadding=0, bottomPadding=0)
    doc.addPageTemplates([
        PageTemplate(id="portada", frames=[primera], onPage=lambda c, d: _banda(c, ep, seudonimizado),
                     autoNextPageTemplate="siguientes"),
        PageTemplate(id="siguientes", frames=[resto], onPage=lambda c, d: _cabecera(c, ep, seudonimizado)),
    ])
    doc.build(historia, canvasmaker=lambda *a, **k: _CanvasNumerado(*a, pie=pie, **k))
    return buf.getvalue()
