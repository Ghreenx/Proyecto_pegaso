"""PEGASO — Portal del analista (Fase 5, etapa 1).

Pantallas: entrar (contraseña + TOTP), bandeja de episodios, detalle del episodio, explorador de eventos
normalizados (todos, estén o no en un caso) y ficha del evento. Decisiones firmadas con el usuario del portal y
solo añadiendo filas: estado del caso, conclusión, vínculos, relaciones y revisión de la IA.
Diseño: docs/fase5/portal-diagnostico-y-diseno.md.
"""
import csv
import datetime as dt
import hashlib
import io
import json
import re
import secrets
import time
from contextlib import closing
from pathlib import Path

import psycopg
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from psycopg.types.json import Jsonb
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from . import analisis_ia, anonimizador, consulta, glosario, ips, motivos, timefmt, users
from .config import load
from .db import Database

HERE = Path(__file__).parent
PAGE = 50
EVENTS_PAGE = 50
CSV_MAX = 5000
EVIDENCE_MAX = 300
PRIORITIES = ["P4", "P3", "P2", "P1", "P0", "INDETERMINADO"]
SOURCES = ["FortiGate", "Suricata", "Zeek", "Isolation Forest", "Destination Discovery"]
CASE_STATUS = {"open": "Abierto", "in_progress": "En investigación", "resolved": "Resuelto", "closed": "Cerrado", "reopened": "Reabierto"}
REASON_REQUIRED = ("resolved", "closed", "reopened")
CONCLUSIONS = {"confirmed_malicious": "Malicioso confirmado", "authorized_activity": "Actividad autorizada", "benign": "Benigno",
               "false_positive": "Falso positivo", "inconclusive": "No concluyente"}
LINK_DECISIONS = {"confirmed": "Confirmar", "rejected": "Rechazar"}
RELATION_DECISIONS = {"validated": "Validar", "rejected": "Rechazar"}
# 033/034: al VALIDAR hay que decir QUÉ se confirma. Solo 'corroboration' (sobre una relación
# técnica con un episodio IDS/TI >= P2 enfrente) puede elevar la prioridad vía C1/C2.
RELATION_SCOPES = {"contextual": "Asociación contextual", "technical": "Relación técnica",
                   "corroboration": "Corroboración de seguridad"}
NIVEL_RELACION = {"temporal_coincidence": "contextual", "technical_correlation": "técnica",
                  "security_corroboration": "corroboración"}
AI_DECISIONS = {"approved": "Aprobada", "needs_correction": "Por corregir", "rejected": "Rechazada"}
ACTION_TYPES = {"contener_aislar": "Contener / aislar", "preservar_evidencia": "Preservar evidencia",
                "bloquear": "Bloquear", "monitorizar": "Monitorizar", "ninguna": "Ninguna", "otra": "Otra"}
AI_STATUS = {"pending": "En cola", "running": "Analizando", "completed": "Terminada", "failed": "Fallida", "superseded": "Reemplazada"}
VALIDATION_STATUS = {"pending_human_review": "sin avisos", "needs_correction": "con avisos"}
# Avisos de la validación de la IA (v0.5 y v0.6), en lenguaje del analista; el detalle va en el title
AI_FLAGS = {"possible_unsupported_synthetic_assertion": "afirma que algo es sintético sin respaldo",
            "behavior_evidence_not_cited": "no cita ninguna anomalía de comportamiento",
            "priority_evidence_not_cited": "no cita la evidencia que decide la prioridad",
            "ip_not_in_context": "menciona IP que no están en el episodio",
            "text_too_long": "algún texto es más largo de lo pedido"}
AI_PROVIDERS = {"groq": "Groq", "ollama-local": "modelo local (respaldo)"}
AI_CONFIDENCE = {"baja": "baja", "media": "media", "alta": "alta", "low": "baja", "medium": "media", "high": "alta"}
AI_WHERE = {"portal_descubrir": "Portal · Descubrir eventos", "portal_episodio": "Portal · este episodio", "fortigate": "FortiGate",
            "equipo": "Equipo afectado", "wazuh": "Wazuh", "inteligencia_amenazas": "Inteligencia de amenazas", "otro": "Otro"}
ROUTES = {"candidate": "candidato", "context": "contexto"}
REGLAS_FILTRO = ["B1", "I1", "I2", "I3", "I4", "I5", "T1", "T2", "T3", "T4", "V1", "V2", "A1", "C2"]
# fuente de la evidencia, derivada de la familia de regla (prefijo): B=anomalía, I=IDS, T=TI, V=antivirus
FUENTES = {"isolation_forest": ("Isolation Forest (anomalía)", "B"), "suricata": ("Suricata (IDS)", "I"),
           "ti": ("Inteligencia de amenazas", "T"), "fortigate": ("FortiGate (antivirus)", "V")}
RANGOS_DIAS = {"24h": 1, "7d": 7, "30d": 30}
RANGOS_LABEL = {"": "Todo el tiempo", "24h": "Últimas 24 h", "7d": "Últimos 7 días", "30d": "Últimos 30 días"}
LOGIN_WINDOW, LOGIN_MAX_PER_IP = 600, 20      # además del bloqueo por cuenta, límite por IP
PENDING_SECONDS = 300                         # tiempo para escribir el código TOTP tras la contraseña
RANGES = {"15m": dt.timedelta(minutes=15), "1h": dt.timedelta(hours=1), "24h": dt.timedelta(hours=24), "7d": dt.timedelta(days=7),
          "30d": dt.timedelta(days=30), "todo": None}
RANGE_LABELS = {"15m": "Últimos 15 minutos", "1h": "Última hora", "24h": "Últimas 24 horas", "7d": "Últimos 7 días", "30d": "Últimos 30 días",
                "todo": "Todo"}
BUCKETS = [dt.timedelta(minutes=m) for m in (1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 10080)]
HIST_ORIGIN = dt.datetime(2000, 1, 3, tzinfo=dt.timezone(dt.timedelta(hours=-5)))   # barras alineadas a la hora de Ecuador
TOP_FIELDS = [("fuente", "fuente"), ("accion", "accion"), ("ruta", "ruta"), ("protocolo", "protocolo"), ("destino_puerto", "destino_puerto"),
              ("origen_ip", "origen_ip"), ("destino_ip", "destino_ip"), ("firma", "left(firma, 120)")]
TOP_LABELS = {"fuente": "Fuente", "accion": "Acción", "ruta": "Ruta del gate", "protocolo": "Protocolo", "destino_puerto": "Puerto de destino",
              "origen_ip": "IP de origen", "destino_ip": "IP de destino", "firma": "Firma"}
# Campos de la fila desplegable: (nombre en la búsqueda, columna, etiqueta). nombre None = no se filtra por él.
EVENT_FIELDS = [("fuente", "fuente", "Fuente"), ("sensor", "sensor", "Sensor"), ("sitio", "sitio", "Sitio"), ("clase", "clase", "Clase"),
                ("ruta", "ruta", "Ruta del gate"), ("motivo", "motivo_ruta", "Motivo de la ruta"),
                ("origen_ip", "origen_ip", "IP de origen"), ("origen_puerto", "origen_puerto", "Puerto de origen"),
                ("origen_zona", "origen_zona", "Zona de origen"), ("destino_ip", "destino_ip", "IP de destino"),
                ("destino_puerto", "destino_puerto", "Puerto de destino"), ("destino_zona", "destino_zona", "Zona de destino"),
                ("protocolo", "protocolo", "Protocolo"), ("aplicacion", "aplicacion", "Aplicación"), ("sentido", "sentido", "Sentido"),
                ("accion", "accion", "Acción"), ("firma", "firma", "Firma"), ("categoria", "categoria", "Categoría"),
                ("severidad", "severidad", "Severidad"), ("dominio", "dominio", "Dominio"), ("host_web", "host_web", "Host web"),
                ("url", "url", "URL"), ("virus", "virus", "Virus"), (None, "anomalia", "Anomalía (puntuación)"),
                (None, "modelo_anomalia", "Modelo de anomalía"), ("ti", "ti_estado", "TI"), ("nat_ip", "nat_ip", "NAT IP"),
                (None, "nat_puerto", "NAT puerto"), (None, "bytes_enviados", "Bytes enviados"), (None, "bytes_recibidos", "Bytes recibidos"),
                ("regla_wazuh", "regla_wazuh", "Regla de Wazuh"), (None, "alerta_wazuh", "Alerta de Wazuh")]


def _like(text):
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def create_app(settings=None):
    settings = settings or load()
    db = Database(settings.db_dsn)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.filters["ec"] = timefmt.ecuador
    templates.env.filters["utc"] = timefmt.utc
    templates.env.filters["intervalo"] = timefmt.interval
    templates.env.globals.update(CASE_STATUS=CASE_STATUS, CONCLUSIONS=CONCLUSIONS, LINK_DECISIONS=LINK_DECISIONS,
                                 RELATION_DECISIONS=RELATION_DECISIONS, RELATION_SCOPES=RELATION_SCOPES, NIVEL_RELACION=NIVEL_RELACION,
                                 AI_DECISIONS=AI_DECISIONS, ACTION_TYPES=ACTION_TYPES, AI_STATUS=AI_STATUS,
                                 VALIDATION_STATUS=VALIDATION_STATUS, ROUTES=ROUTES, PRIORITIES=PRIORITIES,
                                 AI_FLAGS=AI_FLAGS, AI_PROVIDERS=AI_PROVIDERS, AI_CONFIDENCE=AI_CONFIDENCE, AI_WHERE=AI_WHERE,
                                 add_term=consulta.add_term, EVENT_FIELDS=EVENT_FIELDS, RANGE_LABELS=RANGE_LABELS,
                                 TOP_LABELS=TOP_LABELS, SEARCH_FIELDS=sorted(list(consulta.FIELDS) + list(consulta.SPECIAL)),
                                 SOURCES=SOURCES, REASON_REQUIRED=REASON_REQUIRED,
                                 REGLAS_FILTRO=REGLAS_FILTRO, FUENTES=FUENTES, RANGOS_LABEL=RANGOS_LABEL,
                                 termino=glosario.termino, nivel=glosario.nivel, regla=glosario.regla, reglas=glosario.reglas,
                                 confianza_abuseipdb=glosario.confianza_abuseipdb, motivos_abuseipdb=glosario.motivos_abuseipdb,
                                 comentarios_abuseipdb=glosario.comentarios_abuseipdb, motivo_ti=motivos.motivo, ips=ips,
                                 NIVELES=glosario.NIVELES, REGLAS=glosario.REGLAS,
                                 caracteristicas_anomalia=glosario.caracteristicas_anomalia,
                                 rareza=glosario.rareza, rareza_corta=glosario.rareza_corta, escala_rareza=glosario.escala_rareza,
                                 destinos_corto=glosario.destinos_corto, qr_svg=glosario.qr_svg)
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")
    attempts = {}

    def users_db():
        return closing(users.connect(settings.users_db))

    def client_ip(request):
        return request.client.host if request.client else "-"

    def render(request, name, context=None, status=200, user=None):
        ctx = {"user": user, "csrf": request.session.get("csrf", ""), "aviso": request.session.pop("aviso", None),
               "ruta_actual": request.url.path}
        ctx.update(context or {})
        return templates.TemplateResponse(request, name, ctx, status_code=status)

    def back(path, message=None, request=None, tipo="ok"):
        if message and request is not None:
            request.session["aviso"] = {"tipo": tipo, "texto": message}
        return RedirectResponse(path, status_code=303)

    # ------------------------------------------------------------------ seguridad
    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        h = response.headers
        h["Content-Security-Policy"] = ("default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self' data:; "
                                        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Cache-Control"] = "no-store"
        if settings.https:
            h["Strict-Transport-Security"] = "max-age=31536000"
        return response

    app.add_middleware(SessionMiddleware, secret_key=settings.secret_key, session_cookie="pegaso_portal",
                       max_age=settings.absolute_hours * 3600, same_site="strict", https_only=settings.https)

    def current_user(request):
        s, now = request.session, time.time()
        name = s.get("usuario")
        if not name:
            return None
        if now - s.get("inicio", 0) > settings.absolute_hours * 3600 or now - s.get("actividad", 0) > settings.idle_minutes * 60:
            s.clear()
            return None
        with users_db() as con:
            row = users.get(con, name)
        if row is None or not row["activo"]:
            s.clear()
            return None
        s["actividad"] = now
        return {"usuario": row["usuario"], "nombre": row["nombre"], "perfil": row["perfil"],
                "admin": bool(row["admin"]), "cambiar_clave": bool(row["cambiar_clave"])}

    def require_user(request: Request):
        user = current_user(request)
        if user is None:
            raise HTTPException(status_code=303, headers={"Location": "/entrar"})
        if user["cambiar_clave"] and not request.url.path.startswith("/mi-cuenta"):
            raise HTTPException(status_code=303, headers={"Location": "/mi-cuenta"})
        return user

    def require_analyst(request: Request, csrf: str = Form("")):
        user = require_user(request)
        if not secrets.compare_digest(csrf, request.session.get("csrf", "")):
            raise HTTPException(status_code=400, detail="El formulario caducó: vuelve a cargar la página e inténtalo de nuevo.")
        if user["perfil"] != "analista":
            raise HTTPException(status_code=403, detail="Tu perfil es de solo lectura.")
        return user

    def require_admin_view(request: Request):
        user = require_user(request)
        if not user["admin"]:
            raise HTTPException(status_code=403, detail="Necesitas permiso de administración.")
        return user

    def require_admin(request: Request, csrf: str = Form("")):
        user = require_admin_view(request)
        if not secrets.compare_digest(csrf, request.session.get("csrf", "")):
            raise HTTPException(status_code=400, detail="El formulario caducó: vuelve a cargar la página e inténtalo de nuevo.")
        return user

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request, exc):
        if exc.status_code == 303:
            return RedirectResponse(exc.headers["Location"], status_code=303)
        return render(request, "error.html", {"mensaje": exc.detail, "codigo": exc.status_code}, status=exc.status_code,
                      user=current_user(request) if exc.status_code != 401 else None)

    def rate_limited(ip):
        now = time.time()
        recent = [t for t in attempts.get(ip, []) if now - t < LOGIN_WINDOW]
        recent.append(now)
        attempts[ip] = recent
        return len(recent) > LOGIN_MAX_PER_IP

    # ------------------------------------------------------------------ entrar y salir
    @app.get("/salud", response_class=PlainTextResponse)
    def health():
        return "ok"

    @app.get("/favicon.ico")
    def favicon():
        return RedirectResponse("/static/logo.png", status_code=307)

    @app.get("/entrar")
    def login_form(request: Request):
        if current_user(request):
            return back("/")
        request.session["csrf_entrar"] = secrets.token_urlsafe(32)
        return render(request, "entrar.html", {"csrf_entrar": request.session["csrf_entrar"]})

    @app.post("/entrar")
    def login(request: Request, usuario: str = Form(""), clave: str = Form(""), csrf: str = Form("")):
        ip = client_ip(request)
        if not secrets.compare_digest(csrf, request.session.get("csrf_entrar", "")):
            return back("/entrar", "El formulario caducó; inténtalo de nuevo.", request, "error")
        if rate_limited(ip):
            return render(request, "entrar.html", {"error": "Demasiados intentos desde tu equipo. Espera unos minutos.",
                                                   "csrf_entrar": request.session["csrf_entrar"]}, status=429)
        usuario = usuario.strip()
        with users_db() as con:
            row, motivo = users.verify_password(con, usuario, clave, ip, settings)
            if row is not None and not settings.require_totp:
                users.mark_login(con, usuario, ip)
        if row is None:
            msg = "Cuenta bloqueada temporalmente por intentos fallidos." if motivo == "bloqueada" else "Usuario o contraseña incorrectos."
            return render(request, "entrar.html", {"error": msg, "csrf_entrar": request.session["csrf_entrar"]}, status=401)
        request.session.clear()
        if settings.require_totp:
            request.session.update(pendiente=usuario, pendiente_t=time.time(), csrf_entrar=secrets.token_urlsafe(32))
            return back("/entrar/codigo")
        return start_session(request, row)

    def start_session(request, row):
        now = time.time()
        request.session.clear()
        request.session.update(usuario=row["usuario"], inicio=now, actividad=now, csrf=secrets.token_urlsafe(32))
        return back("/")

    @app.get("/entrar/codigo")
    def totp_form(request: Request):
        if not request.session.get("pendiente") or time.time() - request.session.get("pendiente_t", 0) > PENDING_SECONDS:
            request.session.clear()
            return back("/entrar")
        return render(request, "codigo.html", {"csrf_entrar": request.session.get("csrf_entrar", "")})

    @app.post("/entrar/codigo")
    def totp(request: Request, codigo: str = Form(""), csrf: str = Form("")):
        ip = client_ip(request)
        pending = request.session.get("pendiente")
        if not pending or time.time() - request.session.get("pendiente_t", 0) > PENDING_SECONDS:
            request.session.clear()
            return back("/entrar", "Pasó el tiempo para escribir el código; vuelve a entrar.", request, "error")
        if not secrets.compare_digest(csrf, request.session.get("csrf_entrar", "")) or rate_limited(ip):
            request.session.clear()
            return back("/entrar", "Vuelve a entrar.", request, "error")
        with users_db() as con:
            ok = users.verify_totp(con, pending, codigo, ip, settings)
            row = users.get(con, pending) if ok else None
        if not ok:
            return render(request, "codigo.html", {"error": "Código incorrecto.", "csrf_entrar": request.session.get("csrf_entrar", "")}, status=401)
        return start_session(request, row)

    @app.post("/salir")
    def logout(request: Request, csrf: str = Form("")):
        user = current_user(request)
        if user and secrets.compare_digest(csrf, request.session.get("csrf", "")):
            with users_db() as con:
                users.audit(con, "salida", user["usuario"], client_ip(request))
        request.session.clear()
        return back("/entrar")

    # ------------------------------------------------------------------ bandeja de episodios
    @app.get("/ayuda")
    def help_page(request: Request, user=Depends(require_user)):
        return render(request, "ayuda.html", {"g": glosario}, user=user)

    @app.get("/")
    def inicio(request: Request, user=Depends(require_user), rango: str = "7d"):
        dias = RANGOS_DIAS.get(rango, 7)
        base = f"coalesce(disposicion, 'ninguna') <> 'actividad_autorizada' AND creado > now() - make_interval(days => {dias})"
        prioridad = {r["prioridad"]: r["n"] for r in db.all(f"SELECT prioridad, count(*) AS n FROM portal.episodios WHERE {base} GROUP BY prioridad")}
        prioridad["sin_evaluar"] = prioridad.pop(None, 0)
        casos = {r["estado"]: r["n"] for r in db.all(f"SELECT coalesce(estado_caso, 'open') AS estado, count(*) AS n FROM portal.episodios WHERE {base} GROUP BY 1")}
        sin_revisar = db.one(f"SELECT count(*) AS n FROM portal.episodios WHERE ia_revision = 'sin_revisar' AND {base}")["n"]
        pendientes = db.one(f"SELECT count(*) AS n FROM portal.episodios WHERE nivel >= 2 AND coalesce(estado_caso, 'open') = 'open' AND ultima_conclusion IS NULL AND {base}")["n"]
        total_ep = db.one(f"SELECT count(*) AS n FROM portal.episodios WHERE {base}")["n"]
        ia = {"aprobadas": 0, "por_corregir": 0, "rechazadas": 0, "en_cola": 0}
        for r in db.all(f"SELECT revision, estado, count(*) AS n FROM portal.evaluaciones_ia WHERE estado <> 'superseded' AND creado > now() - make_interval(days => {dias}) GROUP BY revision, estado"):
            ia["aprobadas"] += r["n"] if r["revision"] == "approved" else 0
            ia["por_corregir"] += r["n"] if r["revision"] == "needs_correction" else 0
            ia["rechazadas"] += r["n"] if r["revision"] == "rejected" else 0
            ia["en_cola"] += r["n"] if r["estado"] in ("pending", "running") else 0
        episodios_dia = db.all("SELECT (creado AT TIME ZONE 'America/Guayaquil')::date AS dia, count(*) AS n "
                               f"FROM portal.episodios WHERE {base} GROUP BY 1 ORDER BY 1")
        eventos_dia = db.all("SELECT * FROM portal.panel_eventos_dia")
        ti = db.one("SELECT * FROM portal.panel_ti")
        anomalias = db.one("SELECT * FROM portal.panel_anomalias")
        return render(request, "inicio.html", {"prioridad": prioridad, "casos": casos, "sin_revisar": sin_revisar,
                                              "pendientes": pendientes, "total_ep": total_ep, "ia": ia,
                                              "episodios_dia": episodios_dia, "eventos_dia": eventos_dia,
                                              "ti": ti, "anomalias": anomalias, "rango": rango, "dias": dias}, user=user)

    @app.get("/episodios")
    def inbox(request: Request, user=Depends(require_user), prioridad: str = "todas", estado: str = "", host: str = "",
              pruebas: str = "0", ia: str = "", regla: str = "", fuente: str = "", rango: str = "", orden: str = "reciente",
              pagina: int = 1):
        where, params = [], []
        if prioridad == "p2+":
            where.append("nivel >= 2")
        elif prioridad in PRIORITIES:
            where.append("prioridad = %s")
            params.append(prioridad)
        elif prioridad == "sin_evaluar":
            where.append("prioridad IS NULL")
        if estado in CASE_STATUS:
            where.append("estado_caso = %s")
            params.append(estado)
        if host.strip():
            where.append("host LIKE %s")
            params.append(_like(host.strip())[1:])
        if regla in REGLAS_FILTRO:
            where.append("reglas ~ %s")
            params.append(r'(^|,)' + regla + r'(,|$)')
        if fuente in FUENTES:
            where.append("reglas ~ %s")
            params.append(r'(^|,)' + FUENTES[fuente][1] + r'[0-9]')
        if rango in RANGOS_DIAS:
            where.append("ultimo > now() - make_interval(days => %s)")
            params.append(RANGOS_DIAS[rango])
        if pruebas != "1":
            where.append("coalesce(disposicion, 'ninguna') <> 'actividad_autorizada'")
        if ia == "sin_revisar":
            where.append("ia_revision = 'sin_revisar'")
        w = ("WHERE " + " AND ".join(where)) if where else ""
        pagina = max(1, pagina)
        orden_sql = ("nivel DESC, ultimo DESC NULLS LAST, episodio DESC" if orden == "prioridad"
                     else "ultimo DESC NULLS LAST, episodio DESC")
        total = db.one(f"SELECT count(*) AS n FROM portal.episodios {w}", params)["n"]
        rows = db.all(f"SELECT * FROM portal.episodios {w} ORDER BY {orden_sql} LIMIT %s OFFSET %s",
                      params + [PAGE, (pagina - 1) * PAGE])
        filters = {"prioridad": prioridad, "estado": estado, "host": host, "pruebas": pruebas, "ia": ia,
                   "regla": regla, "fuente": fuente, "rango": rango, "orden": orden}
        return render(request, "bandeja.html", {"rows": rows, "total": total, "pagina": pagina, "paginas": max(1, -(-total // PAGE)),
                                                "f": filters}, user=user)

    # ------------------------------------------------------------------ informes (periodo; imprimible con Ctrl+P)
    @app.get("/informes")
    def informes(request: Request, user=Depends(require_user), rango: str = "7d"):
        dias = RANGOS_DIAS.get(rango, 7)
        base = f"coalesce(disposicion, 'ninguna') <> 'actividad_autorizada' AND creado > now() - make_interval(days => {dias})"
        prioridad = {r["prioridad"]: r["n"] for r in db.all(f"SELECT prioridad, count(*) AS n FROM portal.episodios WHERE {base} GROUP BY prioridad")}
        prioridad["sin_evaluar"] = prioridad.pop(None, 0)
        casos = {r["estado"]: r["n"] for r in db.all(f"SELECT coalesce(estado_caso, 'open') AS estado, count(*) AS n FROM portal.episodios WHERE {base} GROUP BY 1")}
        total_ep = db.one(f"SELECT count(*) AS n FROM portal.episodios WHERE {base}")["n"]
        ia = {"aprobadas": 0, "por_corregir": 0, "rechazadas": 0, "terminadas": 0}
        for r in db.all(f"SELECT revision, estado, count(*) AS n FROM portal.evaluaciones_ia WHERE estado <> 'superseded' AND creado > now() - make_interval(days => {dias}) GROUP BY revision, estado"):
            ia["aprobadas"] += r["n"] if r["revision"] == "approved" else 0
            ia["por_corregir"] += r["n"] if r["revision"] == "needs_correction" else 0
            ia["rechazadas"] += r["n"] if r["revision"] == "rejected" else 0
            ia["terminadas"] += r["n"] if r["estado"] == "completed" else 0
        episodios_dia = db.all("SELECT (creado AT TIME ZONE 'America/Guayaquil')::date AS dia, count(*) AS n "
                               f"FROM portal.episodios WHERE {base} GROUP BY 1 ORDER BY 1")
        top_hosts = db.all(f"SELECT host, count(*) AS n FROM portal.episodios WHERE {base} AND host IS NOT NULL GROUP BY host ORDER BY n DESC, host LIMIT 10")
        por_regla = db.all(f"SELECT regla, count(*) AS n FROM (SELECT unnest(string_to_array(reglas, ',')) AS regla "
                           f"FROM portal.episodios WHERE {base} AND reglas IS NOT NULL) t GROUP BY regla ORDER BY n DESC, regla")
        conclusiones = {r["c"]: r["n"] for r in db.all(f"SELECT ultima_conclusion AS c, count(*) AS n FROM portal.episodios WHERE {base} AND ultima_conclusion IS NOT NULL GROUP BY 1")}
        try:   # ejecuciones de escenarios de prueba (migración 030); sin ella, la sección lo avisa
            escenarios = db.all("SELECT escenario_id, escenario, nota, desde, hasta, estaciones, detectada, episodio_principal, "
                                "nivel_principal, completitud FROM portal.escenarios ORDER BY desde DESC, escenario_id DESC")
        except (psycopg.errors.UndefinedTable, psycopg.errors.InsufficientPrivilege):
            escenarios = None
        ahora = db.one("SELECT now() AS t")["t"]
        return render(request, "informe.html", {"rango": rango, "dias": dias, "prioridad": prioridad, "casos": casos,
                                                "total_ep": total_ep, "ia": ia, "episodios_dia": episodios_dia,
                                                "top_hosts": top_hosts, "por_regla": por_regla, "conclusiones": conclusiones,
                                                "escenarios": escenarios, "ahora": ahora}, user=user)

    # ------------------------------------------------------------------ informe de una ejecución de escenario (030)
    # La página y el PDF muestran lo mismo: métricas del extractor de escenarios, episodios y análisis de la IA,
    # con las estaciones, los equipos y los textos sin IP internas (seudónimos de eval.pseudonimos).
    FUENTES_ESCENARIO = [("FortiGate", "fortigate", "#1f4e79"), ("Suricata", "suricata", "#2f6fb0"),
                         ("Zeek", "zeek", "#5b8fc9"), ("Isolation Forest (anomalías)", "isolation_forest", "#6a4ea8"),
                         ("Otras fuentes", "otras", "#8696b0")]

    def escenario_datos(escenario_id):
        try:
            esc = db.one("SELECT * FROM portal.escenarios WHERE escenario_id = %s", (escenario_id,))
        except (psycopg.errors.UndefinedTable, psycopg.errors.InsufficientPrivilege):
            raise HTTPException(status_code=404, detail="Los informes de escenarios necesitan la migración 030.")
        if esc is None:
            raise HTTPException(status_code=404, detail="No existe esa ejecución de escenario.")
        episodios = db.all("SELECT * FROM portal.escenario_episodios WHERE escenario_id = %s "
                           "ORDER BY eventos_ejecucion DESC, episodio", (escenario_id,))
        analisis = analisis_de(esc["episodio_principal"])
        if analisis:   # el informe de escenarios va siempre seudonimizado
            anon = anonimizador.Anonimizador(db)
            anon.preparar([json.dumps(analisis, ensure_ascii=False)])
            analisis = _anon_obj(anon, analisis)
        return esc, episodios, analisis

    def _pct(valor):
        return "—" if valor is None else f"{float(valor) * 100:.0f} %"

    def _seg(a, b):
        return (b - a).total_seconds() if a and b else None

    @app.get("/informes/escenarios/{escenario_id}")
    def informe_escenario(request: Request, escenario_id: int, user=Depends(require_user)):
        esc, episodios, analisis = escenario_datos(escenario_id)
        fuentes = [{"nombre": n, "n": int(esc[k] or 0), "color": c} for n, k, c in FUENTES_ESCENARIO]
        hitos = [(nombre, t, _seg(esc["desde"], t)) for nombre, t in (
            ("Inicio de la ventana de ejecución", esc["desde"]), ("Primer evento de la estación", esc["primer_evento"]),
            ("Primer episodio creado", esc["primer_episodio_creado"]),
            ("Análisis de la IA terminado (episodio principal)", esc["analisis_ia_terminado"]),
            ("Fin de la ventana de ejecución", esc["hasta"]))]
        cifras = {"completitud": _pct(esc["completitud"]), "pureza": _pct(esc["pureza"]),
                  "hasta_episodio": timefmt.duration(_seg(esc["primer_evento"], esc["primer_episodio_creado"])),
                  "duracion": timefmt.duration(_seg(esc["desde"], esc["hasta"]))}
        return render(request, "informe_escenario.html", {
            "esc": esc, "episodios": episodios, "ia": analisis, "fuentes": fuentes,
            "maxf": max([f["n"] for f in fuentes] + [1]), "hitos": hitos, "cifras": cifras,
            "duracion": timefmt.duration}, user=user)

    @app.get("/informes/escenarios/{escenario_id}/pdf")
    def informe_escenario_pdf(request: Request, escenario_id: int, user=Depends(require_user), descargar: int = 0):
        from . import informe_pdf   # reportlab solo se carga al pedir un PDF
        esc, episodios, analisis = escenario_datos(escenario_id)
        ahora = db.one("SELECT now() AS t")["t"]
        pdf = informe_pdf.construir_pdf_escenario(esc, episodios, analisis, ahora, user["nombre"] or "")
        nombre = "pegaso-escenario-{}-{}.pdf".format(re.sub(r"[^A-Za-z0-9_-]+", "-", esc["escenario"] or "x").strip("-") or "x",
                                                     escenario_id)
        modo = "attachment" if descargar else "inline"
        return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": f'{modo}; filename="{nombre}"'})

    # ------------------------------------------------------------------ activos (inventario, solo lectura)
    @app.get("/activos")
    def assets(request: Request, user=Depends(require_user), criticidad: str = "", activo: str = "1", q: str = ""):
        where, params = [], []
        if criticidad in ("low", "medium", "high", "critical"):
            where.append("criticidad = %s")
            params.append(criticidad)
        if activo == "1":
            where.append("activo = true")
        elif activo == "0":
            where.append("activo = false")
        if q.strip():
            like = _like(q.strip())
            where.append("(ip ILIKE %s OR coalesce(hostname, '') ILIKE %s OR coalesce(nombre, '') ILIKE %s)")
            params += [like, like, like]
        w = ("WHERE " + " AND ".join(where)) if where else ""
        total = db.one(f"SELECT count(*) AS n FROM portal.activos {w}", params)["n"]
        rows = db.all(f"SELECT * FROM portal.activos {w} ORDER BY CASE criticidad WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                      "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, ip_inet", params)
        return render(request, "activos.html", {"rows": rows, "total": total,
                                               "f": {"criticidad": criticidad, "activo": activo, "q": q}}, user=user)

    # ------------------------------------------------------------------ episodio
    def ip_pairs(rows):
        """(IP, puerto) de origen y de destino de cada fila, para buscar lo que se sabe de ellas (017)."""
        return [(r[ip], r[puerto]) for r in rows for ip, puerto in (("origen_ip", "origen_puerto"), ("destino_ip", "destino_puerto"))]

    def episode_or_404(episodio):
        ep = db.one("SELECT * FROM portal.episodios WHERE episodio = %s", (episodio,))
        if ep is None:
            raise HTTPException(status_code=404, detail="No existe ese episodio.")
        return ep

    @app.get("/episodios/{episodio}")
    def episode(request: Request, episodio: int, user=Depends(require_user)):
        ep = episode_or_404(episodio)
        rule_ids = ep["reglas"].split(",") if ep["reglas"] else []
        rules = db.all("SELECT * FROM portal.reglas WHERE regla = ANY(%s) ORDER BY regla", (rule_ids,))
        # MITRE ATT&CK determinista: técnica(s) + mitigación(es) derivadas de las reglas del episodio (050).
        # to_regclass evita romper la página si la migración 050 aún no está aplicada (la vista no existe).
        attack = None
        if db.one("SELECT to_regclass('portal.episodio_attack') IS NOT NULL AS existe")["existe"]:
            attack_row = db.one("SELECT tecnicas FROM portal.episodio_attack WHERE episodio = %s", (episodio,))
            attack = attack_row["tecnicas"] if attack_row else None
        evidence = db.all("SELECT * FROM portal.episodio_evidencia WHERE episodio = %s "
                          "ORDER BY (papel = 'base') DESC, nivel DESC NULLS LAST, hora DESC NULLS LAST LIMIT %s", (episodio, EVIDENCE_MAX))
        relations = db.all("SELECT * FROM portal.episodio_relaciones WHERE episodio = %s ORDER BY relacion", (episodio,))
        history = db.all("SELECT * FROM portal.episodio_historial WHERE episodio = %s ORDER BY cuando DESC NULLS LAST LIMIT 200", (episodio,))
        ai = db.all("SELECT * FROM portal.evaluaciones_ia WHERE episodio = %s AND estado <> 'superseded' "
                    "ORDER BY creado DESC, trabajo DESC LIMIT 10", (episodio,))
        # CBR: casos parecidos recuperados para los análisis de este episodio, cuáles citó la IA, y acciones tomadas.
        casos = db.all("SELECT * FROM portal.casos_similares WHERE episodio = %s ORDER BY trabajo DESC, puntaje DESC", (episodio,))
        citados = {(r["trabajo"], r["caso"]) for r in db.all("SELECT trabajo, caso FROM portal.casos_citados WHERE episodio = %s", (episodio,))}
        acciones = db.all("SELECT * FROM portal.acciones WHERE episodio = %s ORDER BY cuando DESC", (episodio,))
        ipdata = ips.buscar(db, ip_pairs(evidence))      # 017: lo que se sabe de las IP de la evidencia
        return render(request, "episodio.html", {"ep": ep, "rules": rules, "evidence": evidence, "evidence_max": EVIDENCE_MAX,
                                                 "attack": attack, "relations": relations, "history": history, "ai": ai, "ipdata": ipdata,
                                                 "casos": casos, "citados": citados, "acciones": acciones}, user=user)

    # ------------------------------------------------------------------ informe individual del episodio (PDF)
    # Otra perspectiva que la ficha: portada con la prioridad, línea de tiempo por fuente, cadena evidencia ->
    # reglas -> prioridad, evidencia clave, IA, casos parecidos y decisiones. Dos modos: uso interno (con IP y
    # nombre del equipo) o seudonimizado (IP internas -> seudónimo, dominios internos ocultos, sin nombre del equipo).
    def _traducir_decision(tipo, que):
        tablas = {"revision_ia": AI_DECISIONS, "decision_vinculo": LINK_DECISIONS, "decision_relacion": RELATION_DECISIONS}
        if tipo in tablas and que:
            codigo, _, resto = que.partition(" ")
            return tablas[tipo].get(codigo, codigo) + (f" {resto}" if resto else "")
        return que

    def _anon_obj(anon, valor):
        if isinstance(valor, str):
            return anon(valor)
        if isinstance(valor, list):
            return [_anon_obj(anon, x) for x in valor]
        if isinstance(valor, dict):
            return {k: _anon_obj(anon, v) for k, v in valor.items()}
        return valor

    def analisis_de(episodio):
        """Último análisis terminado del episodio en forma común y solo texto. Entiende los dos formatos de la IA:
        0.6 (Groq, P2-P4, claves en español con objetos) y 0.5 (modelo local, P0-P1, claves en inglés)."""
        if not episodio:
            return None
        t = db.one("SELECT trabajo, analisis, revision FROM portal.evaluaciones_ia WHERE episodio = %s AND estado = 'completed' "
                   "AND analisis IS NOT NULL ORDER BY terminado DESC NULLS LAST, trabajo DESC LIMIT 1", (episodio,))
        n = analisis_ia.normalizar(t["analisis"]) if t else None
        if n is not None:
            n["revision"] = AI_DECISIONS.get(t["revision"]) if t["revision"] else None
        return n

    def episodio_datos(episodio, seudonimizado):
        ep = dict(episode_or_404(episodio))
        evidencia = [dict(r) for r in db.all(
            "SELECT hora, fuente, clase, origen_ip, origen_puerto, destino_ip, destino_puerto, protocolo, accion, firma, "
            "dominio, virus, anomalia, papel, regla, nivel FROM portal.episodio_evidencia WHERE episodio = %s "
            "ORDER BY hora NULLS LAST LIMIT 5000", (episodio,))]
        catalogo = {r["regla"]: {"nivel": r["nivel"], "descripcion": r["descripcion"]}
                    for r in db.all("SELECT regla, nivel, descripcion FROM portal.reglas")}
        ia = analisis_de(episodio)
        citados = {r["caso"] for r in db.all("SELECT caso FROM portal.casos_citados WHERE episodio = %s", (episodio,))}
        casos = {}
        for r in db.all("SELECT caso, puntaje, caso_prioridad, caso_conclusion, trabajo FROM portal.casos_similares "
                        "WHERE episodio = %s ORDER BY trabajo DESC, puntaje DESC", (episodio,)):
            casos.setdefault(r["caso"], {**dict(r), "citado": r["caso"] in citados,
                                         "caso_conclusion": CONCLUSIONS.get(r["caso_conclusion"], r["caso_conclusion"])})
        casos = sorted(casos.values(), key=lambda k: -float(k["puntaje"] or 0))
        decisiones = [dict(r) for r in db.all(
            "SELECT cuando, tipo, que, detalle, quien FROM portal.episodio_historial WHERE episodio = %s AND tipo IN "
            "('estado_caso', 'conclusion', 'revision_ia', 'decision_vinculo', 'decision_relacion') ORDER BY cuando", (episodio,))]
        decisiones += [{"cuando": r["cuando"], "tipo": "accion", "que": ACTION_TYPES.get(r["tipo"], r["tipo"]),
                        "detalle": r["detalle"], "quien": r["analista"]}
                       for r in db.all("SELECT tipo, detalle, analista, cuando FROM portal.acciones WHERE episodio = %s", (episodio,))]
        for d in decisiones:
            d["que"] = _traducir_decision(d["tipo"], d["que"])
        decisiones.sort(key=lambda d: d["cuando"] or dt.datetime.min.replace(tzinfo=dt.timezone.utc))

        if seudonimizado:
            anon = anonimizador.Anonimizador(db)
            textos = [ep.get("host"), ep.get("observable"), ep.get("resumen"), json.dumps(ia, ensure_ascii=False)]
            for e in evidencia:
                textos += [e["origen_ip"], e["destino_ip"], e["firma"], e["dominio"]]
            for d in decisiones:
                textos += [d["que"], d["detalle"]]
            anon.preparar(textos)
            for k in ("host", "observable", "resumen"):
                ep[k] = anon(ep.get(k))
            ep["nombre_activo"] = None          # el nombre del equipo puede delatar a la organización
            for e in evidencia:
                for k in ("origen_ip", "destino_ip", "firma", "dominio"):
                    e[k] = anon(e[k])
            ia = _anon_obj(anon, ia)
            for d in decisiones:
                d["que"], d["detalle"] = anon(d["que"]), anon(d["detalle"])
        return {"ep": ep, "evidencia": evidencia, "catalogo": catalogo, "ia": ia, "casos": casos,
                "decisiones": decisiones, "etiquetas": {"estado": CASE_STATUS, "conclusion": CONCLUSIONS}}

    @app.get("/episodios/{episodio}/pdf")
    def episode_pdf(request: Request, episodio: int, user=Depends(require_user), seudonimizado: int = 0, descargar: int = 0):
        from . import informe_episodio_pdf   # reportlab solo se carga al pedir un PDF
        datos = episodio_datos(episodio, bool(seudonimizado))
        ahora = db.one("SELECT now() AS t")["t"]
        pdf = informe_episodio_pdf.construir_pdf_episodio(datos, bool(seudonimizado), ahora, user["nombre"] or "")
        nombre = f"pegaso-episodio-{episodio}{'-seudonimizado' if seudonimizado else ''}.pdf"
        modo = "attachment" if descargar else "inline"
        return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": f'{modo}; filename="{nombre}"'})

    @app.get("/informes/episodio")
    def report_episode(request: Request, user=Depends(require_user), episodio: str = "", seudonimizado: str = "",
                       descargar: str = ""):
        n = episodio.strip().lstrip("#").strip()
        if not n.isdigit():
            return back("/informes#episodio", "Escribe el número del episodio (por ejemplo, 5671).", request, "error")
        if db.one("SELECT 1 AS ok FROM portal.episodios WHERE episodio = %s", (int(n),)) is None:
            return back("/informes#episodio", f"No existe el episodio {n}.", request, "error")
        opciones = [o for o, v in (("seudonimizado=1", seudonimizado), ("descargar=1", descargar)) if v]
        return RedirectResponse(f"/episodios/{n}/pdf" + ("?" + "&".join(opciones) if opciones else ""), status_code=303)

    def save(request, path, sql, params, ok_message):
        try:
            db.insert(sql, params)
        except psycopg.Error as e:
            detail = e.diag.message_primary if getattr(e, "diag", None) and e.diag.message_primary else str(e)
            return back(path, "No se pudo guardar: " + detail, request, "error")
        return back(path, ok_message, request)

    @app.post("/episodios/{episodio}/estado")
    def case_status(request: Request, episodio: int, user=Depends(require_analyst), estado: str = Form(""), motivo: str = Form("")):
        episode_or_404(episodio)
        path = f"/episodios/{episodio}"
        if estado not in CASE_STATUS:
            return back(path, "Elige un estado válido.", request, "error")
        if estado in REASON_REQUIRED and not motivo.strip():
            return back(path, "Para resolver, cerrar o reabrir hay que escribir el motivo.", request, "error")
        return save(request, path, "INSERT INTO public.case_status_history (incident_id, status, reason, actor) VALUES (%s, %s, %s, %s)",
                    (episodio, estado, motivo.strip() or None, user["usuario"]), f"Estado del caso: {CASE_STATUS[estado]}.")

    @app.post("/episodios/{episodio}/conclusion")
    def conclusion(request: Request, episodio: int, user=Depends(require_analyst), clasificacion: str = Form(""),
                   texto: str = Form(""), eventos: str = Form("")):
        episode_or_404(episodio)
        path = f"/episodios/{episodio}"
        if clasificacion not in CONCLUSIONS or not texto.strip():
            return back(path, "La conclusión necesita una clasificación y un texto.", request, "error")
        try:
            ids = sorted({int(x) for x in eventos.replace(";", ",").split(",") if x.strip()})
        except ValueError:
            return back(path, "Los eventos citados deben ser números separados por comas.", request, "error")
        if ids:
            found = {r["evento"] for r in db.all("SELECT evento FROM portal.eventos WHERE evento = ANY(%s) AND %s = ANY(episodios)", (ids, episodio))}
            if found != set(ids):
                return back(path, "Estos eventos no son de este episodio: " + ", ".join(str(i) for i in sorted(set(ids) - found)), request, "error")
        return save(request, path, "INSERT INTO public.analyst_conclusions (incident_id, classification, conclusion, evidence_event_ids, analyst) "
                    "VALUES (%s, %s, %s, %s, %s)", (episodio, clasificacion, texto.strip(), ids, user["usuario"]),
                    f"Conclusión guardada: {CONCLUSIONS[clasificacion]}.")

    @app.post("/vinculos/{vinculo}/decision")
    def link_decision(request: Request, vinculo: int, user=Depends(require_analyst), episodio: int = Form(...),
                      decision: str = Form(""), motivo: str = Form("")):
        path = f"/episodios/{episodio}"
        if decision not in LINK_DECISIONS or not motivo.strip():
            return back(path, "La decisión sobre un vínculo necesita un motivo.", request, "error")
        if db.one("SELECT 1 FROM portal.episodio_evidencia WHERE episodio = %s AND vinculo = %s", (episodio, vinculo)) is None:
            raise HTTPException(status_code=404, detail="Ese vínculo no es de este episodio.")
        return save(request, path, "INSERT INTO public.analyst_link_decisions (incident_event_id, decision, reason, analyst) VALUES (%s, %s, %s, %s)",
                    (vinculo, decision, motivo.strip(), user["usuario"]), "Decisión sobre el vínculo guardada.")

    @app.post("/relaciones/{relacion}/decision")
    def relation_decision(request: Request, relacion: int, user=Depends(require_analyst), episodio: int = Form(...),
                          decision: str = Form(""), alcance: str = Form(""), motivo: str = Form("")):
        path = f"/episodios/{episodio}"
        if decision not in RELATION_DECISIONS or not motivo.strip():
            return back(path, "La decisión sobre una relación necesita un motivo.", request, "error")
        rel = db.one("SELECT corroboracion_posible FROM portal.episodio_relaciones WHERE episodio = %s AND relacion = %s",
                     (episodio, relacion))
        if rel is None:
            raise HTTPException(status_code=404, detail="Esa relación no es de este episodio.")
        scope = None
        if decision == "validated":
            # Al validar hay que distinguir qué se confirma; NULL no se acepta (y NULL nunca escala C1/C2).
            if alcance not in RELATION_SCOPES:
                return back(path, "Al validar, indica qué confirmas: asociación contextual, relación técnica o corroboración de seguridad.", request, "error")
            # Corroborar exige criterios de seguridad suficientes (no basta un destino o sesión compartidos).
            if alcance == "corroboration" and not rel["corroboracion_posible"]:
                return back(path, "Esta relación no cumple los criterios para corroborar: hace falta una relación técnica y un episodio IDS/TI de prioridad P2 o superior enfrente. Puedes validarla como asociación contextual o técnica.", request, "error")
            scope = alcance
        return save(request, path, "INSERT INTO public.analyst_relation_decisions (incident_relation_id, decision, reason, analyst, decision_scope) VALUES (%s, %s, %s, %s, %s)",
                    (relacion, decision, motivo.strip(), user["usuario"], scope), "Decisión sobre la relación guardada.")

    @app.post("/ia/{trabajo}/revision")
    def ai_review(request: Request, trabajo: int, user=Depends(require_analyst), episodio: int = Form(...), decision: str = Form(""),
                  motivo: str = Form(""), resumen: str = Form(""), explicacion: str = Form("")):
        path = f"/episodios/{episodio}"
        if decision not in AI_DECISIONS or not motivo.strip():
            return back(path, "La revisión de la IA necesita una decisión y un motivo.", request, "error")
        job = db.one("SELECT estado FROM portal.evaluaciones_ia WHERE trabajo = %s AND episodio = %s", (trabajo, episodio))
        if job is None:
            raise HTTPException(status_code=404, detail="Esa evaluación no es de este episodio.")
        if job["estado"] != "completed":
            return back(path, "Solo se puede revisar una evaluación terminada.", request, "error")
        correction = {k: v.strip() for k, v in (("summary", resumen), ("priority_explanation", explicacion)) if v.strip()}
        return save(request, path, "INSERT INTO public.ai_review_decisions (job_id, decision, reason, correction, analyst) VALUES (%s, %s, %s, %s, %s)",
                    (trabajo, decision, motivo.strip(), Jsonb(correction) if correction else None, user["usuario"]),
                    f"Revisión de la IA guardada: {AI_DECISIONS[decision]}.")

    @app.post("/episodios/{episodio}/accion")
    def response_action(request: Request, episodio: int, user=Depends(require_analyst), tipo: str = Form(""), detalle: str = Form("")):
        episode_or_404(episodio)
        path = f"/episodios/{episodio}"
        if tipo not in ACTION_TYPES or not detalle.strip():
            return back(path, "La acción necesita un tipo y un detalle.", request, "error")
        return save(request, path, "INSERT INTO public.analyst_response_actions (incident_id, action_type, detalle, analyst) VALUES (%s, %s, %s, %s)",
                    (episodio, tipo, detalle.strip(), user["usuario"]), f"Acción registrada: {ACTION_TYPES[tipo]}.")

    @app.post("/ia/{trabajo}/caso/{caso}/util")
    def case_feedback(request: Request, trabajo: int, caso: int, user=Depends(require_analyst), episodio: int = Form(...),
                      util: str = Form(""), nota: str = Form("")):
        path = f"/episodios/{episodio}"
        if util not in ("si", "no"):
            return back(path, "Indica si el caso te sirvió o no.", request, "error")
        if db.one("SELECT 1 FROM portal.casos_similares WHERE trabajo = %s AND caso = %s AND episodio = %s", (trabajo, caso, episodio)) is None:
            raise HTTPException(status_code=404, detail="Ese caso no se recuperó para este análisis.")
        return save(request, path, "INSERT INTO public.ai_case_feedback (job_id, case_incident_id, util, nota, analyst) VALUES (%s, %s, %s, %s, %s)",
                    (trabajo, caso, util == "si", nota.strip() or None, user["usuario"]), "Gracias, anotado si el caso sirvió.")

    # ------------------------------------------------------------------ explorador de eventos ("Descubrir")
    def event_query(q, t, ini, fin, desde, hasta, fuente="", ruta="", en_caso=""):
        """Condiciones, parámetros y rango de tiempo (inicio, fin). ValueError -> mensaje para el analista."""
        conditions, params = consulta.parse(q)
        legacy = []
        if fuente in SOURCES:
            legacy.append(consulta.add_term("", "fuente", fuente))
        if ruta in ("candidate", "context"):
            legacy.append(f"ruta:{ruta}")
        if en_caso in ("si", "no"):
            legacy.append(f"en_caso:{en_caso}")
        if legacy:
            c2, p2 = consulta.parse(" ".join(legacy))
            conditions, params = conditions + c2, params + p2
        now = dt.datetime.now(dt.timezone.utc)
        start = end = None
        try:
            if ini or fin:
                start = dt.datetime.fromisoformat(ini) if ini else None
                end = dt.datetime.fromisoformat(fin) if fin else None
            elif desde or hasta:
                start = timefmt.start_of_day(desde) if desde else None
                end = timefmt.start_of_day(hasta) + dt.timedelta(days=1) if hasta else None
            elif RANGES.get(t) is not None:
                start, end = now - RANGES[t], now
        except ValueError:
            raise ValueError("fecha u hora no válida (usa AAAA-MM-DD)")
        if start:
            conditions = conditions + ["hora >= %s"]
            params = params + [start]
        if end:
            conditions = conditions + ["hora < %s"]
            params = params + [end]
        return conditions, params, start, end

    def where_sql(conditions):
        return ("WHERE " + " AND ".join(conditions)) if conditions else ""

    def histogram(conditions, params, start, end):
        w = where_sql(conditions)
        if start is None or end is None:
            span = db.one(f"SELECT min(hora) AS a, max(hora) AS b FROM portal.eventos {w}", params)
            if not span or span["a"] is None:
                return [], None, start, end
            start, end = start or span["a"], end or (span["b"] + dt.timedelta(seconds=1))
        step = next((b for b in BUCKETS if (end - start) / b <= 60), BUCKETS[-1])
        rows = db.all(f"SELECT date_bin(%s, hora, %s) AS b, count(*) AS n FROM portal.eventos {w} GROUP BY 1 ORDER BY 1",
                      [step, HIST_ORIGIN] + params)
        return rows, step, start, end

    def top_values(conditions, params, limit=5):
        """Valores más frecuentes de varios campos en una sola pasada (GROUPING SETS)."""
        cols = ", ".join(f"GROUPING({expr}) AS g_{name}, {expr} AS v_{name}" for name, expr in TOP_FIELDS)
        sets = ", ".join(f"({expr})" for _, expr in TOP_FIELDS)
        rows = db.all(f"SELECT {cols}, count(*) AS n FROM portal.eventos {where_sql(conditions)} GROUP BY GROUPING SETS ({sets})", params)
        out = {name: [] for name, _ in TOP_FIELDS}
        for r in rows:
            for name, _ in TOP_FIELDS:
                if r[f"g_{name}"] == 0:
                    if r[f"v_{name}"] is not None:
                        out[name].append((r[f"v_{name}"], r["n"]))
                    break
        return {k: sorted(v, key=lambda x: -x[1])[:limit] for k, v in out.items()}

    @app.get("/eventos")
    def events(request: Request, user=Depends(require_user), q: str = "", t: str = "24h", ini: str = "", fin: str = "", desde: str = "",
               hasta: str = "", fuente: str = "", ruta: str = "", en_caso: str = "", pagina: int = 1):
        pagina = max(1, pagina)
        f = {"q": q, "t": t, "ini": ini, "fin": fin, "desde": desde, "hasta": hasta}
        ctx = {"f": f, "rows": [], "total": 0, "pagina": pagina, "paginas": 1, "hist": [], "top": {}, "error": None}
        try:
            conditions, params, start, end = event_query(q, t, ini, fin, desde, hasta, fuente, ruta, en_caso)
        except ValueError as e:
            ctx["error"] = str(e)
            return render(request, "eventos.html", ctx, user=user)
        hist, step, start, end = histogram(conditions, params, start, end)
        total = sum(h["n"] for h in hist)
        sin_hora = sum(h["n"] for h in hist if h["b"] is None)    # eventos sin hora: no caben en ninguna barra
        hist = [h for h in hist if h["b"] is not None]
        peak = max((h["n"] for h in hist), default=0)
        bars = [{"ini": h["b"], "fin": h["b"] + step, "n": h["n"], "alto": (h["n"] / peak) if peak else 0} for h in hist]
        rows = db.all(f"SELECT * FROM portal.eventos {where_sql(conditions)} ORDER BY hora DESC NULLS LAST, evento DESC LIMIT %s OFFSET %s",
                      params + [EVENTS_PAGE, (pagina - 1) * EVENTS_PAGE]) if total else []
        ctx.update(rows=rows, total=total, sin_hora=sin_hora, hist=bars, paso=step, inicio=start, fin_rango=end, ipdata=ips.buscar(db, ip_pairs(rows)),
                   top=top_values(conditions, params) if total else {}, paginas=max(1, -(-total // EVENTS_PAGE)))
        return render(request, "eventos.html", ctx, user=user)

    @app.get("/eventos.csv")
    def events_csv(request: Request, user=Depends(require_user), q: str = "", t: str = "24h", ini: str = "", fin: str = "", desde: str = "",
                   hasta: str = "", fuente: str = "", ruta: str = "", en_caso: str = ""):
        try:
            conditions, params, _, _ = event_query(q, t, ini, fin, desde, hasta, fuente, ruta, en_caso)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        rows = db.all(f"SELECT * FROM portal.eventos {where_sql(conditions)} ORDER BY hora DESC NULLS LAST, evento DESC LIMIT %s", params + [CSV_MAX])
        cols = ["evento", "hora_ecuador", "hora_utc", "fuente", "sensor", "sitio", "clase", "ruta", "origen_ip", "origen_puerto", "origen_zona",
                "destino_ip", "destino_puerto", "destino_zona", "protocolo", "aplicacion", "sentido", "accion", "firma", "categoria",
                "severidad", "dominio", "virus", "anomalia", "ti_estado", "ti_proveedores", "reputacion_abuseipdb",
                "nat_ip", "nat_puerto", "episodios"]
        out = io.StringIO()
        wr = csv.writer(out)
        wr.writerow(cols)
        for r in rows:
            vals = dict(r, hora_ecuador=timefmt.ecuador(r["hora"]), hora_utc=timefmt.utc(r["hora"]),
                        ti_proveedores=",".join(r["ti_proveedores"] or []) if isinstance(r["ti_proveedores"], list) else r["ti_proveedores"],
                        episodios=",".join(str(x) for x in (r["episodios"] or [])))
            wr.writerow(["" if vals.get(c) is None else vals.get(c) for c in cols])
        with users_db() as con:
            users.audit(con, "exportacion_csv", user["usuario"], client_ip(request), f"{len(rows)} eventos")
        return Response(out.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="pegaso-eventos.csv"'})

    @app.get("/eventos/{evento}")
    def event(request: Request, evento: int, user=Depends(require_user)):
        ev = db.one("SELECT * FROM portal.eventos WHERE evento = %s", (evento,))
        if ev is None:
            raise HTTPException(status_code=404, detail="No existe ese evento.")
        anomalia = db.one("SELECT * FROM portal.evento_anomalia WHERE evento = %s", (evento,))   # 018: por qué es anómala
        ti = db.all("SELECT * FROM portal.evento_ti WHERE evento = %s ORDER BY proveedor", (evento,))
        abuse = next((t for t in ti if t["proveedor"] == "AbuseIPDB"), None)   # A0/A8: datos y tramo de AbuseIPDB
        originals = []
        for o in db.all("SELECT * FROM portal.evidencia_original WHERE evento = %s ORDER BY recuperado", (evento,)):
            ok = hashlib.sha256(o["documento"].encode("utf-8")).hexdigest() == o["sha256"]
            try:
                pretty = json.dumps(json.loads(o["documento"]), indent=2, ensure_ascii=False)
            except ValueError:
                pretty = o["documento"]
            originals.append(dict(o, verificado=ok, bonito=pretty))
        ipdata = ips.buscar(db, ip_pairs([ev]))                # 017: también las IP buenas, que no crean evento de TI
        return render(request, "evento.html", {"ev": ev, "ti": ti, "abuse": abuse, "originals": originals, "ipdata": ipdata,
                                               "anomalia": anomalia, "ya_ti": {t["proveedor"] for t in ti}}, user=user)

    # ------------------------------------------------------------------ cuenta propia (autoservicio)
    @app.get("/mi-cuenta")
    def my_account(request: Request, user=Depends(require_user)):
        secret = request.session.pop("totp_nuevo", None)
        uri = users.provisioning_uri(secret, user["usuario"]) if secret else None
        return render(request, "mi_cuenta.html", {"forzar": user["cambiar_clave"], "totp_secret": secret, "totp_uri": uri}, user=user)

    @app.post("/mi-cuenta/clave")
    def my_password(request: Request, user=Depends(require_user), csrf: str = Form(""), actual: str = Form(""),
                    nueva: str = Form(""), repetir: str = Form("")):
        if not secrets.compare_digest(csrf, request.session.get("csrf", "")):
            return back("/mi-cuenta", "El formulario caducó; vuelve a intentarlo.", request, "error")
        if nueva != repetir:
            return back("/mi-cuenta", "Las contraseñas nuevas no coinciden.", request, "error")
        with users_db() as con:
            ok, motivo = users.change_own_password(con, user["usuario"], actual, nueva)
        if not ok:
            msg = {"actual": "La contraseña actual no es correcta.",
                   "politica": "La nueva contraseña debe tener al menos 12 caracteres.",
                   "cuenta": "La cuenta no está disponible."}.get(motivo, "No se pudo cambiar la contraseña.")
            return back("/mi-cuenta", msg, request, "error")
        return back("/mi-cuenta", "Contraseña actualizada.", request)

    @app.post("/mi-cuenta/totp")
    def my_totp(request: Request, user=Depends(require_user), csrf: str = Form("")):
        if not secrets.compare_digest(csrf, request.session.get("csrf", "")):
            return back("/mi-cuenta", "El formulario caducó; vuelve a intentarlo.", request, "error")
        with users_db() as con:
            secret = users.new_totp(con, user["usuario"])
        request.session["totp_nuevo"] = secret
        return back("/mi-cuenta", "Segundo factor renovado: añádelo en tu aplicación con la clave de abajo.", request)

    # ------------------------------------------------------------------ cuentas (administración)
    @app.get("/cuentas")
    def accounts(request: Request, user=Depends(require_admin_view)):
        with users_db() as con:
            rows = [dict(r) for r in con.execute(
                "SELECT usuario, nombre, perfil, admin, activo, ultimo_acceso, creado_por FROM usuarios ORDER BY usuario")]
        nuevo = request.session.pop("cuenta_nueva", None)
        return render(request, "cuentas.html", {"rows": rows, "nuevo": nuevo}, user=user)

    @app.post("/cuentas")
    def create_account(request: Request, user=Depends(require_admin), usuario: str = Form(""), nombre: str = Form(""),
                       perfil: str = Form(""), es_admin: str = Form("")):
        usuario = usuario.strip()
        if perfil not in ("analista", "lector"):
            return back("/cuentas", "Elige un perfil válido.", request, "error")
        if not nombre.strip():
            return back("/cuentas", "Escribe el nombre de la persona.", request, "error")
        temp = users.generate_temp_password()
        with users_db() as con:
            if users.get(con, usuario) is not None:
                return back("/cuentas", "Ya existe una cuenta con ese usuario.", request, "error")
            try:
                secret = users.create_user(con, usuario, nombre.strip(), perfil, temp, admin=(es_admin == "1"),
                                           creado_por=user["usuario"], temporal=True)
            except ValueError as e:
                return back("/cuentas", "No se pudo crear: " + str(e), request, "error")
        request.session["cuenta_nueva"] = {"usuario": usuario, "clave": temp, "totp": secret,
                                            "uri": users.provisioning_uri(secret, usuario)}
        return back("/cuentas", f"Cuenta {usuario} creada.", request)

    @app.post("/cuentas/{objetivo}/clave")
    def reset_password(request: Request, objetivo: str, user=Depends(require_admin)):
        temp = users.generate_temp_password()
        with users_db() as con:
            ok = users.set_password(con, objetivo, temp, temporal=True)
        if not ok:
            return back("/cuentas", "No existe esa cuenta.", request, "error")
        request.session["cuenta_nueva"] = {"usuario": objetivo, "clave": temp, "solo_clave": True}
        return back("/cuentas", f"Contraseña temporal nueva para {objetivo}.", request)

    @app.post("/cuentas/{objetivo}/totp")
    def reset_totp(request: Request, objetivo: str, user=Depends(require_admin)):
        with users_db() as con:
            secret = users.new_totp(con, objetivo)
        if not secret:
            return back("/cuentas", "No existe esa cuenta.", request, "error")
        request.session["cuenta_nueva"] = {"usuario": objetivo, "totp": secret,
                                            "uri": users.provisioning_uri(secret, objetivo), "solo_totp": True}
        return back("/cuentas", f"Segundo factor renovado para {objetivo}.", request)

    @app.post("/cuentas/{objetivo}/estado")
    def account_status(request: Request, objetivo: str, user=Depends(require_admin), activar: str = Form("")):
        activo = activar == "1"
        if not activo and objetivo == user["usuario"]:
            return back("/cuentas", "No puedes desactivarte a ti mismo.", request, "error")
        with users_db() as con:
            row = users.get(con, objetivo)
            if row is None:
                return back("/cuentas", "No existe esa cuenta.", request, "error")
            if not activo and row["admin"] and users.count_admins(con) <= 1:
                return back("/cuentas", "No puedes desactivar el último administrador.", request, "error")
            users.set_active(con, objetivo, activo)
        return back("/cuentas", f"Cuenta {objetivo} {'activada' if activo else 'desactivada'}.", request)

    @app.post("/cuentas/{objetivo}/admin")
    def account_admin(request: Request, objetivo: str, user=Depends(require_admin), conceder: str = Form("")):
        dar = conceder == "1"
        with users_db() as con:
            row = users.get(con, objetivo)
            if row is None:
                return back("/cuentas", "No existe esa cuenta.", request, "error")
            if not dar and row["admin"] and users.count_admins(con) <= 1:
                return back("/cuentas", "No puedes quitar el último administrador.", request, "error")
            users.set_admin(con, objetivo, dar)
        return back("/cuentas", f"Permiso de administración {'concedido' if dar else 'retirado'} a {objetivo}.", request)

    @app.get("/cuentas/accesos")
    def account_log(request: Request, user=Depends(require_admin_view)):
        with users_db() as con:
            rows = [dict(r) for r in con.execute(
                "SELECT cuando, evento, usuario, ip, detalle FROM accesos ORDER BY id DESC LIMIT 200")]
        return render(request, "accesos.html", {"rows": rows}, user=user)

    return app
