"""Lenguaje de búsqueda del explorador de eventos (al estilo del DQL de Wazuh, pero sobre los campos normalizados).

  texto libre                busca en firma, categoría, dominio, host web, URL y virus
  RED-INT-C.23 (sola)       una IP o red escrita sola se busca como origen o destino
  campo:valor                igualdad sin distinguir mayúsculas (accion:blocked)
  campo:*parte*              comodines con * (firma:*MALWARE*)
  campo:"con espacios"       valores con espacios entre comillas
  -campo:valor               excluye (-ruta:context)
  ip:RED-INT-C.23           origen o destino; también CIDR: ip:RED-INT-C/24
  puerto:443                 puerto de origen o destino
  episodio:1234 / en_caso:si|no / proveedor:ThreatFox
Todos los términos se combinan con Y (AND). Solo se usan campos de la lista blanca, siempre con parámetros.
"""
import ipaddress
import re

TEXT, IP, INT = "texto", "ip", "entero"
FIELDS = {   # alias -> (columna de portal.eventos, tipo)
    "fuente": ("fuente", TEXT), "sensor": ("sensor", TEXT), "sitio": ("sitio", TEXT), "clase": ("clase", TEXT),
    "ruta": ("ruta", TEXT), "motivo": ("motivo_ruta", TEXT),
    "origen_ip": ("origen_inet", IP), "destino_ip": ("destino_inet", IP),
    "origen_puerto": ("origen_puerto", INT), "destino_puerto": ("destino_puerto", INT),
    "origen_zona": ("origen_zona", TEXT), "destino_zona": ("destino_zona", TEXT),
    "protocolo": ("protocolo", TEXT), "aplicacion": ("aplicacion", TEXT), "sentido": ("sentido", TEXT), "accion": ("accion", TEXT),
    "firma": ("firma", TEXT), "categoria": ("categoria", TEXT), "severidad": ("severidad", TEXT), "dominio": ("dominio", TEXT),
    "host_web": ("host_web", TEXT), "url": ("url", TEXT), "virus": ("virus", TEXT), "ti": ("ti_estado", TEXT),
    "nat_ip": ("nat_ip", TEXT), "regla_wazuh": ("regla_wazuh", TEXT), "evento": ("evento", INT),
}
SPECIAL = ("ip", "puerto", "episodio", "en_caso", "proveedor", "anomalia", "reputacion", "rareza")
FREE_TEXT = ("firma", "categoria", "dominio", "host_web", "url", "virus")
TOKEN = re.compile(r'(-?)(?:([^\s:"]+):)?(?:"([^"]*)"|(\S+))')


def _like(value, wildcard):
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return escaped.replace("*", "%") if wildcard else "%" + escaped + "%"


def _ip_condition(cols, value):
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            return "(" + " OR ".join(f"{c} <<= %s::cidr" for c in cols) + ")", [str(net)] * len(cols)
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"«{value}» no es una IP ni una red válida")
    return "(" + " OR ".join(f"{c} = %s::inet" for c in cols) + ")", [str(ip)] * len(cols)


def _looks_like_ip(value):
    try:
        ipaddress.ip_network(value, strict=False) if "/" in value else ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _int(value, name):
    if not value.isdigit():
        raise ValueError(f"{name} debe ser un número")
    return int(value)


# Rareza del Isolation Forest: la puntuación se guarda como texto; se compara como número con una guarda.
ANOM_EXPR = "(CASE WHEN anomalia ~ '^[0-9]+(\\.[0-9]+)?$' THEN anomalia::numeric END)"
_OP = re.compile(r"^\s*(>=|<=|>|<|=)?\s*(.+?)\s*$")


def _num_term(expr, value):
    """Comparación numérica de un umbral: campo:>=0.6 o campo:0.6 (por defecto, mayor o igual)."""
    m = _OP.match(value or "")
    op = m.group(1) if m and m.group(1) else ">="
    raw = (m.group(2) if m else value or "").replace(",", ".")
    try:
        num = float(raw)
    except ValueError:
        raise ValueError(f"«{value}» no es un número (usa p. ej. >=0.6)")
    return f"{expr} {op} %s", [num]


def term(name, value):
    """Condición SQL (texto con %s) y parámetros de un término campo:valor."""
    if name == "ip":
        return _ip_condition(("origen_inet", "destino_inet"), value)
    if name == "puerto":
        n = _int(value, "puerto")
        return "(origen_puerto = %s OR destino_puerto = %s)", [n, n]
    if name == "episodio":
        return "%s = ANY(episodios)", [_int(value, "episodio")]
    if name == "en_caso":
        if value.lower() not in ("si", "sí", "no"):
            raise ValueError("en_caso solo admite si o no")
        return ("episodios IS NULL" if value.lower() == "no" else "episodios IS NOT NULL"), []
    if name == "proveedor":
        return "EXISTS (SELECT 1 FROM jsonb_array_elements_text(coalesce(ti_proveedores, '[]'::jsonb)) p WHERE lower(p) = lower(%s))", [value]
    if name == "anomalia":
        return _num_term(ANOM_EXPR, value)
    if name == "rareza":
        if value.strip().lower() == "marcada":
            return f"{ANOM_EXPR} >= %s", [0.5]
        raise ValueError("rareza solo admite «marcada»; para un umbral usa anomalia:>=0.6")
    if name == "reputacion":
        niveles = {"ninguna": "reputacion_abuseipdb = 0",
                   "aislados": "(reputacion_abuseipdb >= 1 AND reputacion_abuseipdb < 25)",
                   "reportada": "(reputacion_abuseipdb >= 25 AND reputacion_abuseipdb < 75)",
                   "mala": "reputacion_abuseipdb >= 75"}
        clave = value.strip().lower()
        if clave in niveles:
            return niveles[clave], []
        return _num_term("reputacion_abuseipdb", value)
    col, kind = FIELDS[name]
    if kind == IP:
        return _ip_condition((col,), value)
    if kind == INT:
        return f"{col} = %s", [_int(value, name)]
    if "*" in value:
        return f"{col}::text ILIKE %s", [_like(value, True)]
    return f"lower({col}::text) = lower(%s)", [value]


def parse(query):
    """Devuelve (condiciones, parámetros). Lanza ValueError con un mensaje para el analista."""
    conditions, params = [], []
    for neg, name, quoted, bare in TOKEN.findall(query or ""):
        value = quoted if quoted or (bare == "" and name) else bare
        if name and not quoted and _looks_like_ip(f"{name}:{value}"):   # IPv6 escrita sola (fe80::1)
            name, value = "", f"{name}:{value}"
        if name:
            if name not in FIELDS and name not in SPECIAL:
                raise ValueError(f"campo desconocido «{name}». Campos: " + ", ".join(sorted(list(FIELDS) + list(SPECIAL))))
            if value == "":
                raise ValueError(f"falta el valor de {name}")
            cond, p = term(name, value)
        else:
            if value.upper() in ("AND", "Y"):
                continue
            if _looks_like_ip(value):
                cond, p = term("ip", value)
                conditions.append(f"NOT coalesce({cond}, false)" if neg else cond)
                params += p
                continue
            like = _like(value, "*" in value)
            cond = "(" + " OR ".join(f"{c} ILIKE %s" for c in FREE_TEXT) + ")"
            p = [like] * len(FREE_TEXT)
        conditions.append(f"NOT coalesce({cond}, false)" if neg else cond)
        params += p
    return conditions, params


def add_term(query, name, value, exclude=False):
    """Añade campo:valor (o su exclusión) a la consulta, entre comillas si hace falta."""
    v = str(value).replace('"', "'")
    token = f'{"-" if exclude else ""}{name}:' + (f'"{v}"' if re.search(r'[\s"]', v) or v == "" else v)
    return (query.strip() + " " + token).strip()
