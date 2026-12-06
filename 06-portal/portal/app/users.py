"""Cuentas del portal (SQLite en la VM del portal; la base de PEGASO no guarda credenciales).

Contraseñas con Argon2id; segundo factor TOTP (RFC 6238) sin reutilización del mismo código;
bloqueo temporal tras varios fallos y registro de accesos.
"""
import datetime as dt
import secrets
import sqlite3
import time

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

PROFILES = ("analista", "lector")
MIN_PASSWORD = 12
_ph = PasswordHasher()
# Hash fijo para gastar el mismo tiempo cuando el usuario no existe (no revela qué usuarios hay)
_DUMMY_HASH = _ph.hash("pegaso-portal-usuario-inexistente")

SCHEMA = """
CREATE TABLE IF NOT EXISTS usuarios (
    usuario          TEXT PRIMARY KEY,
    nombre           TEXT NOT NULL,
    perfil           TEXT NOT NULL CHECK (perfil IN ('analista', 'lector')),
    hash             TEXT NOT NULL,
    totp             TEXT,
    totp_ultimo      INTEGER NOT NULL DEFAULT 0,
    activo           INTEGER NOT NULL DEFAULT 1,
    fallos           INTEGER NOT NULL DEFAULT 0,
    bloqueado_hasta  REAL NOT NULL DEFAULT 0,
    creado           TEXT NOT NULL,
    ultimo_acceso    TEXT,
    admin            INTEGER NOT NULL DEFAULT 0,
    cambiar_clave    INTEGER NOT NULL DEFAULT 0,
    creado_por       TEXT
);
CREATE TABLE IF NOT EXISTS accesos (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    cuando   TEXT NOT NULL,
    usuario  TEXT,
    ip       TEXT,
    evento   TEXT NOT NULL,
    detalle  TEXT
);
"""


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def connect(path):
    con = sqlite3.connect(path, timeout=10, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    _ensure_columns(con)
    return con


def _ensure_columns(con):
    """Añade columnas nuevas a una base de cuentas ya existente (aditivo y seguro)."""
    cols = {r["name"] for r in con.execute("PRAGMA table_info(usuarios)")}
    for nombre, definicion in (("admin", "INTEGER NOT NULL DEFAULT 0"),
                               ("cambiar_clave", "INTEGER NOT NULL DEFAULT 0"),
                               ("creado_por", "TEXT")):
        if nombre not in cols:
            con.execute(f"ALTER TABLE usuarios ADD COLUMN {nombre} {definicion}")


def audit(con, event, user=None, ip=None, detail=None):
    con.execute("INSERT INTO accesos (cuando, usuario, ip, evento, detalle) VALUES (?, ?, ?, ?, ?)",
                (_now(), user, ip, event, detail))


def check_password_policy(password):
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"la contraseña debe tener al menos {MIN_PASSWORD} caracteres")


def create_user(con, user, name, profile, password, admin=False, creado_por=None, temporal=False):
    if profile not in PROFILES:
        raise ValueError("perfil debe ser analista o lector")
    if not user or not user.replace("_", "").replace(".", "").replace("-", "").isalnum():
        raise ValueError("usuario: solo letras, números, punto, guion y guion bajo")
    check_password_policy(password)
    secret = pyotp.random_base32()
    con.execute("INSERT INTO usuarios (usuario, nombre, perfil, hash, totp, creado, admin, cambiar_clave, creado_por) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (user, name, profile, _ph.hash(password), secret, _now(), 1 if admin else 0, 1 if temporal else 0, creado_por))
    audit(con, "cuenta_creada", user, detail=profile + (", admin" if admin else ""))
    return secret


def set_password(con, user, password, temporal=False):
    check_password_policy(password)
    n = con.execute("UPDATE usuarios SET hash = ?, cambiar_clave = ?, fallos = 0, bloqueado_hasta = 0 WHERE usuario = ?",
                    (_ph.hash(password), 1 if temporal else 0, user)).rowcount
    if n:
        audit(con, "clave_cambiada", user)
    return n == 1


def generate_temp_password():
    """Contraseña temporal segura (se muestra una vez; el usuario la cambia al entrar)."""
    return secrets.token_urlsafe(12)


def change_own_password(con, user, current, new):
    """Autoservicio: cambia la propia contraseña comprobando la actual. Devuelve (ok, motivo)."""
    row = get(con, user)
    if row is None or not row["activo"]:
        return False, "cuenta"
    try:
        _ph.verify(row["hash"], current)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False, "actual"
    try:
        check_password_policy(new)
    except ValueError:
        return False, "politica"
    con.execute("UPDATE usuarios SET hash = ?, cambiar_clave = 0 WHERE usuario = ?", (_ph.hash(new), user))
    audit(con, "clave_cambiada", user, detail="autoservicio")
    return True, None


def set_admin(con, user, admin):
    n = con.execute("UPDATE usuarios SET admin = ? WHERE usuario = ?", (1 if admin else 0, user)).rowcount
    if n:
        audit(con, "admin_concedido" if admin else "admin_retirado", user)
    return n == 1


def count_admins(con, solo_activos=True):
    q = "SELECT count(*) AS n FROM usuarios WHERE admin = 1" + (" AND activo = 1" if solo_activos else "")
    return con.execute(q).fetchone()["n"]


def new_totp(con, user):
    secret = pyotp.random_base32()
    n = con.execute("UPDATE usuarios SET totp = ?, totp_ultimo = 0 WHERE usuario = ?", (secret, user)).rowcount
    if n:
        audit(con, "totp_renovado", user)
    return secret if n else None


def set_active(con, user, active):
    n = con.execute("UPDATE usuarios SET activo = ?, fallos = 0, bloqueado_hasta = 0 WHERE usuario = ?", (1 if active else 0, user)).rowcount
    if n:
        audit(con, "cuenta_activada" if active else "cuenta_desactivada", user)
    return n == 1


def provisioning_uri(secret, user):
    return pyotp.TOTP(secret).provisioning_uri(name=user, issuer_name="PEGASO portal")


def get(con, user):
    return con.execute("SELECT * FROM usuarios WHERE usuario = ?", (user,)).fetchone()


def _fail(con, row, ip, settings, event):
    fallos = row["fallos"] + 1
    lock = time.time() + settings.lock_minutes * 60 if fallos >= settings.max_failures else 0
    con.execute("UPDATE usuarios SET fallos = ?, bloqueado_hasta = ? WHERE usuario = ?",
                (0 if lock else fallos, lock, row["usuario"]))
    audit(con, event, row["usuario"], ip, "cuenta bloqueada" if lock else f"fallo {fallos}")


def verify_password(con, user, password, ip, settings):
    """Devuelve (fila, motivo). motivo: None si es correcta; 'bloqueada' o 'invalida' si no."""
    row = get(con, user)
    if row is None or not row["activo"]:
        try:
            _ph.verify(_DUMMY_HASH, password or "x")
        except VerificationError:
            pass
        audit(con, "entrada_fallida", user, ip, "usuario inexistente o inactivo")
        return None, "invalida"
    if row["bloqueado_hasta"] > time.time():
        audit(con, "entrada_bloqueada", user, ip)
        return None, "bloqueada"
    try:
        _ph.verify(row["hash"], password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        _fail(con, row, ip, settings, "clave_incorrecta")
        return None, "invalida"
    if _ph.check_needs_rehash(row["hash"]):
        con.execute("UPDATE usuarios SET hash = ? WHERE usuario = ?", (_ph.hash(password), user))
    return row, None


def verify_totp(con, user, code, ip, settings):
    row = get(con, user)
    if row is None or not row["activo"] or not row["totp"]:
        return False
    if row["bloqueado_hasta"] > time.time():
        audit(con, "entrada_bloqueada", user, ip)
        return False
    totp = pyotp.TOTP(row["totp"])
    code = (code or "").strip().replace(" ", "")
    step = None
    for offset in (-1, 0, 1):                      # tolera ±30 s de desfase del reloj
        t = time.time() + offset * totp.interval
        if totp.verify(code, for_time=t, valid_window=0):
            step = int(t // totp.interval)
            break
    if step is None or step <= row["totp_ultimo"]:  # código inválido o ya usado (no se reutiliza)
        _fail(con, row, ip, settings, "codigo_incorrecto")
        return False
    con.execute("UPDATE usuarios SET totp_ultimo = ?, fallos = 0, ultimo_acceso = ? WHERE usuario = ?", (step, _now(), user))
    audit(con, "entrada", user, ip)
    return True


def mark_login(con, user, ip):
    """Entrada sin segundo factor (solo si PEGASO_PORTAL_TOTP=0)."""
    con.execute("UPDATE usuarios SET fallos = 0, ultimo_acceso = ? WHERE usuario = ?", (_now(), user))
    audit(con, "entrada", user, ip, "sin segundo factor")
