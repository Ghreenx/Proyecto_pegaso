"""Seudonimización para informes que salen del portal (PDF del episodio, opción «seudonimizado»).

Las IP internas (RFC1918) se cambian por su seudónimo estable de la evaluación (SRV-01, EQ-03, INT-07...),
el mismo que usan las exportaciones: se pide a la base con eval.seudo() (migración 029; el permiso para el
portal lo da la 030). Si la base aún no lo permite, cada IP interna recibe una etiqueta propia del informe
(«interna-1», «interna-2»...), para poder distinguir equipos sin mostrar la IP. Las IP públicas se dejan (son
observables). Los dominios internos (.local, .lan, .corp...) se cambian por «dominio-interno», porque pueden
revelar el nombre de la organización.

Regla de seguridad: ninguna IP interna sale tal cual en el modo seudonimizado.
"""
import ipaddress
import re

import psycopg

IPV4 = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![0-9])")
DOMINIO_INTERNO = re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:local|lan|internal|intranet|corp|home|localdomain|ad)\b", re.I)
_PRIVADAS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _ip(texto):
    try:
        return ipaddress.ip_address(texto)
    except ValueError:
        return None


def es_interna(texto):
    ip = _ip(texto)
    return ip is not None and ip.version == 4 and any(ip in n for n in _PRIVADAS)


class Anonimizador:
    """Uso: a = Anonimizador(db); a.preparar([textos...]); a(texto) -> texto sin IP internas.

    a.origen dice de dónde salieron los seudónimos: «evaluacion» (eval.seudo) o «informe» (etiquetas locales).
    """

    def __init__(self, db):
        self.db = db
        self.mapa = {}
        self.origen = "evaluacion"

    def preparar(self, textos):
        ips = set()
        for t in textos:
            if t is not None:
                ips.update(m.group(1) for m in IPV4.finditer(str(t)))
        internas = sorted((ip for ip in ips if es_interna(ip) and ip not in self.mapa),
                          key=lambda x: tuple(int(p) for p in x.split(".")))
        if not internas:
            return
        try:
            filas = self.db.all("SELECT ip, eval.seudo(ip::inet) AS s FROM unnest(%s::text[]) AS ip", (internas,))
            self.mapa.update({r["ip"]: r["s"] for r in filas if r["s"]})
        except psycopg.Error:
            self.origen = "informe"     # sin la 030: etiquetas propias del informe, nunca la IP
        n = sum(1 for v in self.mapa.values() if v.startswith("interna-"))
        for ip in internas:
            if not self.mapa.get(ip) or self.mapa[ip] == "interna":
                n += 1
                self.mapa[ip] = f"interna-{n}"

    def _cambiar(self, m):
        ip = m.group(1)
        if ip in self.mapa:
            return self.mapa[ip]
        return "interna" if es_interna(ip) else ip

    def __call__(self, valor):
        if valor is None:
            return None
        s = IPV4.sub(self._cambiar, str(valor))
        return DOMINIO_INTERNO.sub("dominio-interno", s)
