"""Lo que se sabe de las IP que aparecen en el portal (migración 017, vista portal.ip_ti; docs/fase5/portal-datos-ip.md).

Destination Discovery guarda cada IP que consulta en AbuseIPDB, también las buenas (0 %) y las de reportes aislados (1–24 %),
que no crean evento (A7). Aquí se buscan, con UNA consulta por página, las IP públicas de los eventos que se muestran, para
la ficha del evento, la evidencia del episodio y el detalle del explorador. Las IP internas no se consultan fuera: no se buscan.
Sin 017 (la vista no existe) el portal funciona igual, sin estos datos. Todo lo que viene de las fuentes se muestra escapado.
"""
import ipaddress

import psycopg

from . import glosario, motivos, timefmt

ORDEN = {"AbuseIPDB": 0}          # AbuseIPDB primero; las demás fuentes por nombre
ISP_CORTO = 28
# Tipo de uso de AbuseIPDB, en corto para las etiquetas (el nombre completo va en el recuadro y al pasar el ratón)
USO_CORTO = {"Content Delivery Network": "CDN", "Data Center/Web Hosting/Transit": "centro de datos", "Fixed Line ISP": "internet fijo",
             "Mobile ISP": "internet móvil", "Search Engine Spider": "buscador", "Reserved": "reservada"}


def publica(ip):
    """True si la IP es de internet (ni privada, ni compartida de operador, ni reservada, ni de documentación)."""
    try:
        return ipaddress.ip_address(str(ip).strip()).is_global
    except ValueError:
        return False


def buscar(db, pares):
    """pares: [(ip, puerto)] -> {ip: [filas de portal.ip_ti, AbuseIPDB primero]}, solo IP públicas. None si falta 017."""
    ips = {str(ip).strip() for ip, _ in pares if ip and publica(ip)}
    if not ips:
        return {}
    # Algunos registros antiguos de ThreatFox guardan «IP:puerto» como indicador (como en 015)
    indicadores = sorted(ips | {f"{str(ip).strip()}:{p}" for ip, p in pares if ip and str(ip).strip() in ips and p})
    try:
        filas = db.all("SELECT * FROM portal.ip_ti WHERE indicador = ANY(%s)", (indicadores,))
    except psycopg.errors.UndefinedTable:
        return None
    out = {}
    for f in filas:
        f = dict(f)
        f["motivos"] = motivos.motivo({"proveedor": f["proveedor"], "metadata_evento": None, "metadata_cache": f.get("metadata")})["motivos"]
        out.setdefault(f["ip"], []).append(f)
    for lista in out.values():
        lista.sort(key=lambda f: (ORDEN.get(f["proveedor"], 1), f["proveedor"]))
    return out


def _pct(puntuacion):
    return f"{float(puntuacion):g}".replace(".", ",")


def clase(f):
    """Clase CSS de la etiqueta: buena, baja (1–24), alta (25 o más), lista (está en una lista de IOC) u otra."""
    if f["proveedor"] == "AbuseIPDB":
        tramo = glosario.tramo_abuseipdb(f["puntuacion"])
        return {"0": "ip-buena", "1–24": "ip-baja"}.get(tramo, "ip-alta" if tramo else "ip-otra")
    return "ip-lista" if f.get("veredicto") == "listed" else "ip-otra"


def corto(f):
    """Texto corto de la etiqueta: «0 % · CDN · ISP», «reportes aislados · 3 %», «ThreatFox: listada»."""
    if f["proveedor"] == "AbuseIPDB":
        tramo = glosario.tramo_abuseipdb(f["puntuacion"])
        if tramo is None:
            return "AbuseIPDB: sin puntuación"
        if tramo != "0":
            texto = f"{glosario.GRUPOS['abuseipdb_confianza'][1][tramo][0]} · {_pct(f['puntuacion'])} %"
        else:
            texto = f"{_pct(f['puntuacion'])} %"
        partes = [texto]
        if f.get("tipo_uso"):
            partes.append(USO_CORTO.get(f["tipo_uso"]) or (glosario.entrada("abuseipdb_uso", f["tipo_uso"]) or (f["tipo_uso"],))[0])
        if f.get("isp"):
            partes.append(f["isp"] if len(f["isp"]) <= ISP_CORTO else f["isp"][:ISP_CORTO - 1] + "…")
        return " · ".join(partes)
    if f.get("veredicto") == "listed":
        return f"{f['proveedor']}: {'listada' if f.get('vigente') else 'estuvo listada'}" + (
            f" (puerto {f['puerto_ioc']})" if f.get("puerto_ioc") else "")
    return f"{f['proveedor']}: {f.get('veredicto') or f.get('puntuacion') or 'consultada'}"


def consulta(f):
    """«consultada el … (Ecuador), vigente hasta el …» o «consulta del … (vencida: …)»."""
    if f.get("vigente"):
        return f"consultada el {timefmt.ecuador(f['consultado'], False)}" + (
            f", vigente hasta el {timefmt.ecuador(f['vence'], False)}" if f.get("vence") else "")
    porque = (VENCIDA_ABUSEIPDB if f["proveedor"] == "AbuseIPDB" else VENCIDA_LISTA)
    return f"consulta del {timefmt.ecuador(f['consultado'], False)} (vencida: {porque})"


def detalle(f):
    """Texto completo, para el title de la etiqueta (texto plano: Jinja lo escapa)."""
    partes = []
    if f["proveedor"] == "AbuseIPDB":
        tramo = glosario.tramo_abuseipdb(f["puntuacion"])
        if tramo:
            nombre, explicacion = glosario.GRUPOS["abuseipdb_confianza"][1][tramo]
            partes.append(f"AbuseIPDB: {nombre} · {_pct(f['puntuacion'])} %. {explicacion}")
        if f["motivos"]:
            partes.append("Motivo: " + ", ".join(m.nombre + (f" ({m.recuento})" if m.recuento else "") for m in f["motivos"][:4]) + ".")
        if f.get("tipo_uso"):
            partes.append("Uso: " + (glosario.entrada("abuseipdb_uso", f["tipo_uso"]) or (f["tipo_uso"],))[0] + ".")
        if f.get("isp"):
            partes.append(f"ISP: {f['isp']}" + (f" ({f['dominio']})" if f.get("dominio") else "") + ".")
        if f.get("pais"):
            partes.append(f"País: {f['pais']}.")
        if f.get("lista_blanca"):
            partes.append("En la lista blanca de AbuseIPDB.")
        if f.get("tor"):
            partes.append("Nodo de salida de Tor.")
        if f.get("nombres"):
            partes.append("Nombres: " + ", ".join(f["nombres"]) + ".")
    else:
        partes.append(corto(f) + ".")
        if f["motivos"]:
            partes.append("Motivo: " + ", ".join(m.nombre for m in f["motivos"][:4]) + ".")
    partes.append(consulta(f)[0].upper() + consulta(f)[1:] + ".")
    if f["proveedor"] == "AbuseIPDB" and glosario.tramo_abuseipdb(f["puntuacion"]) == "0":
        partes.append(AVISO_CERO)
    return " ".join(partes)


VENCIDA_ABUSEIPDB = "se volverá a consultar cuando Destination Discovery vuelva a ver esta IP y haya cupo"
VENCIDA_LISTA = "la fuente ya no la trae en sus últimas cargas; PEGASO no la usa en las reglas"
AVISO_CERO = "0 % no quiere decir que sea segura: solo que nadie la ha reportado a AbuseIPDB en los últimos 30 días."
SIN_CONSULTA = ("Sin consulta guardada en AbuseIPDB. Destination Discovery solo consulta destinos públicos del tráfico saliente; "
                "puede que esta IP no pasara por ahí o que no hubiera cupo.")
