"""Lectura única del análisis de la IA en sus dos formatos, para los informes en PDF.

PEGASO guarda el análisis con dos formatos, según el carril (ver docs/fase5/manifiesto-evaluacion.md):
  - pegaso-ai-0.6 (Groq, P2-P4): claves en español; «hipotesis», «que_revisar» y «cronologia» son listas de
    OBJETOS ({tipo, explicacion}, {donde, que}, {hora, hecho}) y «tecnica_attack» es un objeto.
  - pegaso-ai-0.5 (modelo local, P0-P1 y respaldo): claves en inglés (summary, assessment, priority_explanation,
    verification, recommended_actions, limitations, confidence low/medium/high).
La ficha del episodio ya distingue los dos (templates/episodio.html). Esta función los deja en una forma común y
SOLO TEXTO, para que los informes no muestren datos crudos ni queden vacíos en P0/P1.
"""

DONDE = {"portal_descubrir": "Portal · Descubrir eventos", "portal_episodio": "Portal · este episodio",
         "fortigate": "FortiGate", "equipo": "Equipo afectado", "wazuh": "Wazuh",
         "inteligencia_amenazas": "Inteligencia de amenazas", "otro": "Otro"}
CONFIANZA = {"baja": "baja", "media": "media", "alta": "alta", "low": "baja", "medium": "media", "high": "alta"}


def _textos(valor):
    if valor is None:
        return []
    if isinstance(valor, list):
        return [str(x).strip() for x in valor if isinstance(x, (str, int, float)) and str(x).strip()]
    return [str(valor).strip()] if str(valor).strip() else []


def _objetos(valor, formato):
    """Lista de objetos (o de textos) -> lista de textos legibles."""
    if not isinstance(valor, list):
        return _textos(valor)
    out = []
    for x in valor:
        if isinstance(x, dict):
            t = formato(x)
            if t and t.strip():
                out.append(t.strip())
        elif isinstance(x, (str, int, float)) and str(x).strip():
            out.append(str(x).strip())
    return out


def _hipotesis(h):
    tipo = {"maliciosa": "Maliciosa", "benigna": "Benigna"}.get(h.get("tipo"), (h.get("tipo") or "Hipótesis").capitalize())
    return f"{tipo}: {h.get('explicacion') or ''}"


def _revisar(c):
    donde = DONDE.get(c.get("donde"), c.get("donde") or "")
    return f"{donde}: {c.get('que') or ''}" if donde else (c.get("que") or "")


def _hecho(h):
    return " · ".join(x for x in (h.get("hora"), h.get("hecho")) if x)


def normalizar(analisis):
    """dict del análisis (cualquiera de los dos formatos) -> forma común, solo texto. None si no hay análisis."""
    if not isinstance(analisis, dict) or not analisis:
        return None
    a = analisis
    if "resumen" in a or "por_que_esta_prioridad" in a:          # formato 0.6 (Groq)
        tec = a.get("tecnica_attack")
        tecnica = None
        if isinstance(tec, dict) and tec.get("id"):
            tecnica = f"{tec.get('id')} · {tec.get('nombre') or ''}. {tec.get('justificacion') or ''}".strip()
        n = {"formato": "pegaso-ai-0.6", "resumen": a.get("resumen"), "valoracion": None,
             "por_que": a.get("por_que_esta_prioridad"),
             "cronologia": _objetos(a.get("cronologia"), _hecho),
             "hipotesis": _objetos(a.get("hipotesis"), _hipotesis),
             "que_revisar": _objetos(a.get("que_revisar"), _revisar),
             "acciones": _textos(a.get("acciones_recomendadas")),
             "tecnica": tecnica,
             "falta": _textos(a.get("falta_informacion")),
             "confianza": CONFIANZA.get(a.get("confianza"), a.get("confianza"))}
    else:                                                         # formato 0.5 (modelo local)
        n = {"formato": "pegaso-ai-0.5", "resumen": a.get("summary"), "valoracion": a.get("assessment"),
             "por_que": a.get("priority_explanation"), "cronologia": [], "hipotesis": [],
             "que_revisar": _textos(a.get("verification")),
             "acciones": _textos(a.get("recommended_actions")),
             "tecnica": None,
             "falta": _textos(a.get("limitations")),
             "confianza": CONFIANZA.get(a.get("confidence"), a.get("confidence"))}
    n["casos_citados"] = [str(x) for x in a.get("casos_citados") or [] if str(x).strip()] \
        if isinstance(a.get("casos_citados"), list) else []
    hay_algo = any(n[k] for k in ("resumen", "valoracion", "por_que", "cronologia", "hipotesis", "que_revisar",
                                  "acciones", "falta"))
    return n if hay_algo else None
