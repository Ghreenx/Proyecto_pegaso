"""Configuración del portal, leída del entorno (en la VM, de un archivo .env fuera de Git)."""
import os
from dataclasses import dataclass


def _bool(name, default):
    return os.environ.get(name, "1" if default else "0").strip().lower() in ("1", "true", "si", "sí", "yes")


@dataclass(frozen=True)
class Settings:
    db_dsn: str          # PEGASO_DB_DSN: conexión a PostgreSQL con la cuenta pegaso_portal (TLS en producción)
    users_db: str        # PEGASO_PORTAL_USERS_DB: SQLite con las cuentas del portal (solo en la VM del portal)
    secret_key: str      # PEGASO_PORTAL_SECRET: firma de las cookies de sesión (32+ caracteres aleatorios)
    https: bool          # PEGASO_PORTAL_HTTPS: cookie Secure y HSTS (siempre detrás de Caddy con TLS)
    require_totp: bool   # PEGASO_PORTAL_TOTP: segundo factor obligatorio (por defecto sí)
    idle_minutes: int    # sesión cerrada tras este tiempo sin actividad
    absolute_hours: int  # sesión cerrada tras este tiempo aunque haya actividad
    max_failures: int    # intentos fallidos antes de bloquear la cuenta
    lock_minutes: int    # duración del bloqueo


def load():
    secret = os.environ.get("PEGASO_PORTAL_SECRET", "")
    if len(secret) < 32:
        raise RuntimeError("PEGASO_PORTAL_SECRET debe tener al menos 32 caracteres aleatorios")
    dsn = os.environ.get("PEGASO_DB_DSN", "")
    if not dsn:
        raise RuntimeError("falta PEGASO_DB_DSN")
    return Settings(
        db_dsn=dsn,
        users_db=os.environ.get("PEGASO_PORTAL_USERS_DB", "/var/lib/pegaso-portal/usuarios.db"),
        secret_key=secret,
        https=_bool("PEGASO_PORTAL_HTTPS", True),
        require_totp=_bool("PEGASO_PORTAL_TOTP", True),
        idle_minutes=int(os.environ.get("PEGASO_PORTAL_IDLE_MIN", "30")),
        absolute_hours=int(os.environ.get("PEGASO_PORTAL_MAX_HORAS", "8")),
        max_failures=int(os.environ.get("PEGASO_PORTAL_MAX_FALLOS", "5")),
        lock_minutes=int(os.environ.get("PEGASO_PORTAL_BLOQUEO_MIN", "15")),
    )
