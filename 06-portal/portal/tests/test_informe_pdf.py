"""Pruebas del PDF de escenarios (portal/app/informe_pdf.py). No necesitan PostgreSQL: usan datos SINTÉTICOS.

Uso:  python -m pytest portal/tests/test_informe_pdf.py -q      (o:  python portal/tests/test_informe_pdf.py)
Se saltan si reportlab no está instalado.
"""
import datetime as dt
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
pytest.importorskip("reportlab")
from app import informe_pdf  # noqa: E402

EC = dt.timezone(dt.timedelta(hours=-5))


def t(h, m, s):
    return dt.datetime(2026, 11, 10, h, m, s, tzinfo=EC)


DETECTADO = {
    "escenario_id": 9001, "escenario": "E1", "nota": "ejemplo sintético", "desde": t(22, 58, 53), "hasta": t(23, 1, 3),
    "estaciones": "INT-90", "eventos_ejecucion": 100, "fortigate": 60, "suricata": 10, "zeek": 28, "isolation_forest": 2,
    "otras": 0, "primer_evento": t(22, 58, 55), "ultimo_evento": t(23, 1, 1), "detectada": True, "completitud": 0.75,
    "pureza": 1.0, "fragmentacion": 2, "eventos_en_episodios": 75, "episodio_principal": 9001, "nivel_principal": "P1",
    "origenes_detectados": 1, "origenes_total": 1, "proporcion_origenes_detectados": 1.0,
    "primer_episodio_creado": t(23, 2, 7), "analisis_ia_terminado": t(23, 4, 31),
}
VACIO = {k: None for k in DETECTADO} | {"escenario_id": 9002, "escenario": "E4", "desde": t(10, 0, 0), "hasta": t(10, 5, 0),
                                         "detectada": False, "fragmentacion": 0, "eventos_ejecucion": 0}
EPISODIOS = [{"episodio": 9001, "eventos_ejecucion": 70, "equipo": "INT-90", "prioridad": "P1", "reglas": "B1",
              "evidencias_base": 70, "primero": t(22, 58, 55), "ultimo": t(23, 1, 1)},
             {"episodio": 9002, "eventos_ejecucion": 5, "equipo": "INT-90", "prioridad": None, "reglas": None,
              "evidencias_base": None, "primero": None, "ultimo": None}]
ANALISIS = {"resumen": "Texto con caracteres fuera de la fuente → ≥ − ✓ 😀 y marcado <b>&</b>",
            "por_que_esta_prioridad": "B1", "hipotesis": ["a", None, "b"], "que_revisar": "texto suelto",
            "acciones_recomendadas": [], "confianza": "media"}


def test_pdf_detectado_con_analisis():
    pdf = informe_pdf.construir_pdf_escenario(DETECTADO, EPISODIOS, analisis_ia.normalizar(GROQ_06), autor="Prueba")
    assert pdf[:5] == b"%PDF-" and pdf.rstrip().endswith(b"%%EOF")


def test_pdf_no_detectado_sin_datos():
    # todo en None / vacío: no debe romper
    pdf = informe_pdf.construir_pdf_escenario(VACIO, [], None)
    assert pdf[:5] == b"%PDF-"


def test_texto_seguro_para_la_fuente():
    s = informe_pdf.texto("a → b ≥ c − d <e> & 😀")
    # se sustituye y después se escapa para el marcado de Paragraph: "->" queda "-&gt;"
    assert "-&gt;" in s and "&gt;=" in s and "c - d" in s and "&lt;e&gt;" in s and "&amp;" in s and "?" in s
    s.encode("cp1252")  # todo lo que queda cabe en la fuente del PDF


def test_duracion_y_porcentaje():
    assert informe_pdf.duracion(None) == "—"
    assert informe_pdf.duracion(45) == "45 s"
    assert informe_pdf.duracion(192) == "3 min 12 s"
    assert informe_pdf.duracion(3900) == "1 h 05 min"
    assert informe_pdf.porcentaje(None) == "—" and informe_pdf.porcentaje(0.75) == "75 %"


# ---------------------------------------------------------------- informe individual del episodio + anonimizador
from app import anonimizador, informe_episodio_pdf  # noqa: E402


class _BaseSeudo:
    """Simula eval.seudo: 10.99.0.5 tiene seudónimo; el resto de internas, «interna» (aún sin asignar)."""

    def all(self, sql, params=()):
        return [{"ip": ip, "s": {"10.99.0.5": "EQ-07"}.get(ip, "interna")} for ip in params[0]]


class _BaseSinPermiso:
    def all(self, sql, params=()):
        import psycopg
        raise psycopg.errors.InsufficientPrivilege("permission denied for schema eval")


def test_anonimizador_con_seudonimos():
    a = anonimizador.Anonimizador(_BaseSeudo())
    t = "de 10.99.0.5 a 10.99.0.20 y 10.99.0.200, luego 203.0.113.7; dns srv01.empresa.local; 10.99.0.50"
    a.preparar([t])
    r = a(t)
    assert "EQ-07" in r and "203.0.113.7" in r and "dominio-interno" in r
    assert "10.99." not in r and "empresa.local" not in r
    assert "interna-1" in r and "interna-2" in r and "interna-3" in r   # sin seudónimo: etiquetas del informe


def test_anonimizador_sin_permiso_nunca_muestra_la_ip():
    a = anonimizador.Anonimizador(_BaseSinPermiso())
    a.preparar(["10.99.0.5 y 192.168.1.10"])
    r = a("10.99.0.5 y 192.168.1.10 y 8.8.8.8")
    assert a.origen == "informe" and "10.99.0.5" not in r and "192.168.1.10" not in r and "8.8.8.8" in r


def test_pdf_episodio_dos_modos():
    ep = {"episodio": 9200, "host": "EQ-07", "prioridad": "P2", "reglas": "E1,I3", "primero": t(10, 0, 4),
          "ultimo": t(10, 7, 41), "eventos": 2, "base": 1, "estado_caso": "in_progress", "criticidad_activo": "medium"}
    ev = [{"hora": t(10, 0, 4), "fuente": "Suricata", "papel": "base", "regla": "I3", "nivel": "P2",
           "firma": "ET DNS Query to a *.top domain", "dominio": "malo.top", "origen_ip": "EQ-07", "destino_ip": "SRV-02",
           "destino_puerto": 53},
          {"hora": None, "fuente": "Zeek", "papel": "context"}]
    datos = {"ep": ep, "evidencia": ev, "catalogo": {"I3": {"nivel": "P2", "descripcion": "x"}}, "ia": analisis_ia.normalizar(LOCAL_05),
             "casos": [{"caso": 1, "puntaje": 0.5, "caso_prioridad": "P1", "caso_conclusion": "Benigno", "citado": True}],
             "decisiones": [{"cuando": t(11, 0, 0), "tipo": "estado_caso", "que": "in_progress", "quien": "x"}],
             "etiquetas": {"estado": {"in_progress": "En investigación"}, "conclusion": {}}}
    for seud in (False, True):
        assert informe_episodio_pdf.construir_pdf_episodio(datos, seud)[:5] == b"%PDF-"
    # episodio sin nada: no debe romper
    vacio = {"ep": {"episodio": 1}, "evidencia": [], "catalogo": {}, "ia": None, "casos": [], "decisiones": []}
    assert informe_episodio_pdf.construir_pdf_episodio(vacio, True)[:5] == b"%PDF-"


# ---------------------------------------------------------------- análisis de la IA: los DOS formatos reales
from app import analisis_ia  # noqa: E402

GROQ_06 = {"resumen": "R", "por_que_esta_prioridad": "P",
           "cronologia": [{"hora": "10:00", "hecho": "consulta"}],
           "hipotesis": [{"tipo": "maliciosa", "explicacion": "malware"}, {"tipo": "benigna", "explicacion": "navegación"}],
           "que_revisar": [{"donde": "portal_episodio", "que": "procesos"}],
           "acciones_recomendadas": ["bloquear"], "tecnica_attack": {"id": "T1071.004", "nombre": "DNS", "justificacion": "j"},
           "falta_informacion": ["procesos"], "confianza": "media", "casos_citados": [9100]}
LOCAL_05 = {"summary": "S", "assessment": "A", "priority_explanation": "P1 por B1", "confidence": "low",
            "verification": ["v1", "v2"], "recommended_actions": ["vigilar"], "limitations": ["solo flujos"],
            "evidence_ids": [1], "casos_citados": []}


def test_normalizar_formato_groq():
    n = analisis_ia.normalizar(GROQ_06)
    assert n["formato"] == "pegaso-ai-0.6" and n["resumen"] == "R" and n["por_que"] == "P"
    assert n["hipotesis"] == ["Maliciosa: malware", "Benigna: navegación"]
    assert n["que_revisar"] == ["Portal · este episodio: procesos"] and n["cronologia"] == ["10:00 · consulta"]
    assert n["tecnica"].startswith("T1071.004 · DNS") and n["confianza"] == "media"
    assert all(isinstance(x, str) for k in ("hipotesis", "que_revisar", "cronologia") for x in n[k])


def test_normalizar_formato_local_p0_p1():
    # el fallo del 2026-11-13: con este formato el informe salía vacío
    n = analisis_ia.normalizar(LOCAL_05)
    assert n["formato"] == "pegaso-ai-0.5" and n["resumen"] == "S" and n["valoracion"] == "A"
    assert n["por_que"] == "P1 por B1" and n["que_revisar"] == ["v1", "v2"] and n["acciones"] == ["vigilar"]
    assert n["falta"] == ["solo flujos"] and n["confianza"] == "baja"


def test_normalizar_vacio():
    assert analisis_ia.normalizar(None) is None and analisis_ia.normalizar({}) is None


def test_pdf_con_los_dos_formatos():
    for a in (GROQ_06, LOCAL_05):
        datos = {"ep": {"episodio": 1, "prioridad": "P1"}, "evidencia": [], "catalogo": {},
                 "ia": analisis_ia.normalizar(a), "casos": [], "decisiones": []}
        assert informe_episodio_pdf.construir_pdf_episodio(datos, False)[:5] == b"%PDF-"
        assert informe_pdf.construir_pdf_escenario(DETECTADO, EPISODIOS, analisis_ia.normalizar(a))[:5] == b"%PDF-"


if __name__ == "__main__":
    for nombre, f in list(globals().items()):
        if nombre.startswith("test_"):
            f()
            print("OK   ", nombre)
    print("RESULTADO: TODO OK")
