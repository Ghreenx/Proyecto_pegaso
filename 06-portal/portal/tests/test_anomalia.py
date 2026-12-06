"""Prueba unitaria del glosario de características de la anomalía (sin base de datos).
Uso:  python -m pytest portal/tests/test_anomalia.py -q
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "portal"))
from app import glosario  # noqa: E402

# Caso realista (como extensions.behavioral.features): muchos puertos y muchos intentos S0.
FEATURES = {"connection_count": 210, "unique_dst_ips": 12, "unique_dst_ports": 40, "unique_p5_dst_ips": 8,
            "unique_external_dst_ips": 4, "p5_connections": 180, "external_connections": 30, "tcp_s0_count": 35,
            "p5_tcp_s0_count": 30, "unique_p5_s0_dst_ips": 6, "unique_p5_s0_dst_ports": 38, "external_tcp_s0_count": 0,
            "bytes_out": 12000, "bytes_in": 8000, "packets_out": 200, "packets_in": 150}


def filas(grupos):
    return {f["nombre"]: f for g in grupos for f in g["filas"]}


def test_agrupa_las_dieciseis_caracteristicas():
    grupos = glosario.caracteristicas_anomalia(FEATURES)
    assert [g["titulo"] for g in grupos] == ["Actividad", "Destinos y puertos", "Intentos sin respuesta (S0)", "Volumen"]
    assert sum(len(g["filas"]) for g in grupos) == 16


def test_resalta_las_relevantes_solo_si_son_mayores_que_cero():
    f = filas(glosario.caracteristicas_anomalia(FEATURES))
    assert f["Puertos distintos"]["resaltar"] is True          # 40 > 0 y es relevante para ataque
    assert f["Intentos internos sin respuesta"]["resaltar"] is True   # 30 > 0
    assert f["Intentos externos sin respuesta"]["resaltar"] is False  # 0: no se resalta
    assert f["Bytes enviados"]["resaltar"] is False            # el volumen nunca se resalta
    assert f["Conexiones en total"]["resaltar"] is False       # la actividad nunca se resalta


def test_valores_y_tipos():
    f = filas(glosario.caracteristicas_anomalia(FEATURES))
    assert f["Puertos distintos"]["valor"] == 40
    assert isinstance(f["Puertos distintos"]["valor"], int)
    assert f["Conexiones en total"]["explicacion"]


def test_solo_muestra_las_presentes():
    grupos = glosario.caracteristicas_anomalia({"unique_dst_ports": 7})
    assert [g["titulo"] for g in grupos] == ["Destinos y puertos"]
    assert len(grupos[0]["filas"]) == 1
    assert grupos[0]["filas"][0]["valor"] == 7


def test_entrada_invalida_no_rompe():
    assert glosario.caracteristicas_anomalia(None) == []
    assert glosario.caracteristicas_anomalia("x") == []
    assert glosario.caracteristicas_anomalia({}) == []


def test_rareza_texto():
    t = str(glosario.rareza(0.674514, 88))
    assert "0,67 de 1" in t
    assert "por encima del umbral 0,50" in t
    assert "88 %" in t
    assert "Isolation Forest" in t          # la explicación cita el método (base, no inventada)
    assert "0,30" in str(glosario.rareza(0.3)) and "por debajo del umbral 0,50" in str(glosario.rareza(0.3))
    assert str(glosario.rareza(None)) == "—"
    assert "88 %" not in str(glosario.rareza(0.674514))   # sin percentil, no lo inventa


def test_nivel_y_rareza_corta():
    # El nivel sale del PERCENTIL (dato propio), no del número suelto
    assert glosario.nivel_rareza(96) == "rareza muy alta"
    assert glosario.nivel_rareza(75) == "rareza alta"
    assert glosario.nivel_rareza(50) == "rareza media"
    assert glosario.nivel_rareza(20) == "rareza baja"
    assert glosario.nivel_rareza(None) is None
    c = str(glosario.rareza_corta(0.674514, 75))
    assert "0,67 · rareza alta" in c
    assert "75 % de las anomalías" in c          # el detalle (tooltip) cita el percentil real
    # Sin percentil no inventa nivel: cae al umbral
    assert "por encima del umbral" in str(glosario.rareza_corta(0.67))
    assert str(glosario.rareza_corta(None)) == "—"


def test_destinos_corto():
    dests = [{"ip": "1.1.1.1", "zona": "external", "conns": 49}, {"ip": "8.8.8.8", "zona": "external", "conns": 30},
             {"ip": "9.9.9.9", "zona": "external", "conns": 10}, {"ip": "2.2.2.2", "zona": "external", "conns": 5}]
    c = str(glosario.destinos_corto(dests))
    assert "1.1.1.1 (49)" in c and "8.8.8.8 (30)" in c and "+1" in c     # 3 visibles + «+1»
    assert glosario.destinos_corto([]) == "" and glosario.destinos_corto(None) == ""


def test_escala_rareza():
    svg = str(glosario.escala_rareza(0.674514))
    assert svg.startswith("<svg") and 'class="rareza"' in svg
    assert "0,67" in svg                     # muestra el número real redondeado
    assert "umbral 0,5" in svg
    # marcador en x = 10 + 0.674514*300 = 212.4
    assert "212.4" in svg
    # recorte a [0,1] para dibujar, pero el número real se muestra
    alto = str(glosario.escala_rareza(1.5))
    assert "310" in alto and "1,50" in alto
    assert glosario.escala_rareza(None) == ""
    assert glosario.escala_rareza("x") == ""
