"""Gestión de cuentas del portal (en la consola de la VM del portal; no hay registro abierto en la web).

  python -m app.admin crear USUARIO "Nombre Apellido" analista|lector [admin]
  python -m app.admin clave USUARIO          # nueva contraseña (se pide sin mostrarla)
  python -m app.admin totp USUARIO           # nuevo segundo factor (invalida el anterior)
  python -m app.admin admin USUARIO          # concede el permiso de administración
  python -m app.admin quitar-admin USUARIO   # retira el permiso de administración
  python -m app.admin desactivar USUARIO
  python -m app.admin activar USUARIO        # también desbloquea
  python -m app.admin listar
  python -m app.admin accesos [N]            # últimos N registros de acceso (por defecto 30)
La contraseña nunca se escribe en la línea de órdenes ni en ningún archivo; el secreto TOTP se muestra una sola vez.
"""
import getpass
import os
import sys
from contextlib import closing

from . import users


def ask_password():
    p1 = getpass.getpass("Contraseña (mínimo 12 caracteres): ")
    p2 = getpass.getpass("Repite la contraseña: ")
    if p1 != p2:
        raise SystemExit("Las contraseñas no coinciden.")
    users.check_password_policy(p1)
    return p1


def show_totp(user, secret):
    print("\nSegundo factor: añade esta cuenta en tu aplicación de autenticación (Google Authenticator, Aegis, FreeOTP…).")
    print(f"  Cuenta: {user}   Emisor: PEGASO portal")
    print(f"  Clave secreta: {secret}")
    print(f"  O el enlace otpauth: {users.provisioning_uri(secret, user)}")
    print("Cópiala ahora: no se vuelve a mostrar.\n")


def main(argv):
    if not argv:
        raise SystemExit(__doc__)
    path = os.environ.get("PEGASO_PORTAL_USERS_DB", "/var/lib/pegaso-portal/usuarios.db")
    cmd, args = argv[0], argv[1:]
    with closing(users.connect(path)) as con:
        if cmd == "crear" and len(args) in (3, 4):
            es_admin = len(args) == 4 and args[3] == "admin"
            if len(args) == 4 and not es_admin:
                raise SystemExit("el cuarto argumento solo puede ser 'admin'")
            secret = users.create_user(con, args[0], args[1], args[2], ask_password(), admin=es_admin, creado_por="consola")
            print(f"Cuenta {args[0]} creada ({args[2]}{', admin' if es_admin else ''}).")
            show_totp(args[0], secret)
        elif cmd == "clave" and len(args) == 1:
            print("Contraseña cambiada." if users.set_password(con, args[0], ask_password()) else "No existe esa cuenta.")
        elif cmd == "totp" and len(args) == 1:
            secret = users.new_totp(con, args[0])
            show_totp(args[0], secret) if secret else print("No existe esa cuenta.")
        elif cmd in ("activar", "desactivar") and len(args) == 1:
            print("Hecho." if users.set_active(con, args[0], cmd == "activar") else "No existe esa cuenta.")
        elif cmd in ("admin", "quitar-admin") and len(args) == 1:
            print("Hecho." if users.set_admin(con, args[0], cmd == "admin") else "No existe esa cuenta.")
        elif cmd == "listar":
            for r in con.execute("SELECT usuario, nombre, perfil, activo, admin, ultimo_acceso FROM usuarios ORDER BY usuario"):
                print(f"{r['usuario']:<20} {r['perfil']:<9} {'admin' if r['admin'] else '-':<6} {'activo' if r['activo'] else 'INACTIVO':<9} último acceso: {r['ultimo_acceso'] or '—'}  {r['nombre']}")
        elif cmd == "accesos":
            n = int(args[0]) if args else 30
            for r in con.execute("SELECT * FROM accesos ORDER BY id DESC LIMIT ?", (n,)):
                print(f"{r['cuando']}  {r['evento']:<18} {r['usuario'] or '-':<16} {r['ip'] or '-':<16} {r['detalle'] or ''}")
        else:
            raise SystemExit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except ValueError as e:
        raise SystemExit(f"Error: {e}")
