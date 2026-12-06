"""Motivo de cada registro de TI, sea cual sea la fuente (pedido de Leonardo, 2026-10-17).

El portal muestra en «Tipo de amenaza / motivo» por qué la fuente señala el indicador: el tipo de amenaza y el malware de
ThreatFox, la amenaza y las etiquetas de URLhaus, las categorías de los reportes de AbuseIPDB… Cada fuente guarda su metadata
a su manera, así que hay un ADAPTADOR por fuente. Primero se usa lo guardado con el evento (metadata_evento: lo que PEGASO
sabía al procesarlo) y, si no trae motivo, la consulta más reciente de ese indicador (metadata_cache, migración 015).

Para añadir una fuente nueva: escribir su función (recibe la fila de portal.evento_ti y devuelve una lista de
Motivo), registrarla en ADAPTADORES con el nombre exacto del proveedor y poner los nombres en español en el glosario.
No hace falta otra migración: la vista ya da la metadata de cualquier fuente.
Todo lo que viene de las fuentes es texto de terceros: se muestra siempre escapado.
"""
from typing import NamedTuple

from .glosario import GRUPOS


class Motivo(NamedTuple):
    nombre: str
    explicacion: str
    recuento: int | None = None


def _dict(v):
    return v if isinstance(v, dict) else {}


def _texto(v, maximo=80):
    return v.strip()[:maximo] if isinstance(v, str) and v.strip() else None


def _traducir(grupo, valor, explicacion_original=None):
    """Nombre en español y explicación; el valor original de la fuente queda en la explicación (se ve al pasar el ratón)."""
    if valor in GRUPOS[grupo][1]:
        nombre, explicacion = GRUPOS[grupo][1][valor]
        return Motivo(nombre, f"{explicacion} (valor original: {valor})")
    return Motivo(valor, explicacion_original or "Valor de la fuente sin traducir todavía.")


def _etiquetas(meta, maximo=4):
    tags = meta.get("tags") if isinstance(meta.get("tags"), list) else []
    limpias = [t.strip()[:30] for t in tags if isinstance(t, str) and t.strip()]
    return [Motivo(f"etiqueta {t}", "Etiqueta que la fuente puso al indicador.") for t in limpias[:maximo]]


def threatfox(fila, meta):
    out = []
    tipo = _texto(fila.get("tipo_amenaza")) or _texto(meta.get("threat_type"))
    if tipo:
        out.append(_traducir("ti_tipo_amenaza", tipo, _texto(meta.get("threat_type_desc"), 200)))
    malware = _texto(fila.get("malware")) or _texto(meta.get("malware_printable")) or _texto(meta.get("malware"))
    if malware:
        out.append(Motivo(f"malware {malware}", "Familia de malware asociada por la fuente."))
    return (out + _etiquetas(meta)) or None


def urlhaus(fila, meta):
    out = []
    tipo = _texto(meta.get("threat")) or _texto(fila.get("tipo_amenaza"))
    if tipo:
        out.append(_traducir("ti_tipo_amenaza", tipo))
    return (out + _etiquetas(meta)) or None


def abuseipdb(fila, meta):
    cats = _dict(meta.get("reports_summary")).get("categories")
    if not isinstance(cats, dict):
        return None                       # esta consulta no pidió el motivo (antes de Discovery v2)
    out = []
    for clave, n in cats.items():
        clave = str(clave)
        if not clave.isdigit() or isinstance(n, bool) or not isinstance(n, int) or n < 1:
            continue
        nombre, explicacion = GRUPOS["abuseipdb_categoria"][1].get(
            clave, (f"categoría {clave} (desconocida)", "AbuseIPDB usa una categoría que PEGASO todavía no tiene en su lista."))
        out.append(Motivo(nombre, f"{explicacion} (categoría {clave} de AbuseIPDB)", n))
    return sorted(out, key=lambda m: -m.recuento)


def generico(fila, meta):
    """Fuente sin adaptador propio: lo que se parezca a un motivo, tal cual."""
    for clave in ("threat_type", "threat", "category", "classification"):
        if _texto(meta.get(clave)):
            return [Motivo(_texto(meta.get(clave)), "Valor de la fuente, sin traducir (fuente sin adaptador en el portal).")]
    return [Motivo(_texto(fila.get("tipo_amenaza")), "Valor de la fuente, sin traducir.")] if _texto(fila.get("tipo_amenaza")) else None


ADAPTADORES = {"ThreatFox": threatfox, "URLhaus": urlhaus, "AbuseIPDB": abuseipdb}


def motivo(fila):
    """{"motivos": [Motivo], "origen": "evento" | "consulta_reciente" | None, "pendiente": bool} para una fila de portal.evento_ti.
    Cada adaptador devuelve None si esa metadata no trae motivo, o la lista (vacía si la fuente dice que no hay ninguno).
    pendiente = AbuseIPDB da motivo, pero ni lo guardado con el evento ni la consulta más reciente lo traen todavía."""
    adaptador = ADAPTADORES.get(fila.get("proveedor"), generico)
    del_evento = fila.get("metadata_evento")
    if "metadata_evento" not in fila and isinstance(fila.get("categorias"), dict):     # vista de 014 (sin 015)
        del_evento = {"reports_summary": {"categories": fila["categorias"]}}
    for origen, meta in (("evento", del_evento), ("consulta_reciente", fila.get("metadata_cache"))):
        if origen == "consulta_reciente" and "metadata_cache" not in fila:
            break                          # vista anterior a 015
        motivos = adaptador(fila, _dict(meta))
        if motivos is not None:
            return {"motivos": motivos, "origen": origen, "pendiente": False}
    return {"motivos": [], "origen": None, "pendiente": fila.get("proveedor") == "AbuseIPDB"}
