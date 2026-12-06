#!/usr/bin/env python3
"""Arma los dos kits de despliegue del portal del analista (Fase 5):
  pegaso-kit-portal-n8n.tgz       servidor n8n (N8N-DB): 013, TLS, pg_hba y proxy solo para el portal
  pegaso-kit-portal-servidor.tgz  servidor del portal (PORTAL): sensores, cortafuegos, Docker, portal y HTTPS
Uso: python deploy/portal/armar_kits.py <carpeta_destino>
Finales de línea LF y permisos de ejecución en los .sh; sin __pycache__."""
import gzip
import hashlib
import io
import os
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
N8N = {
    "aplicar_portal_n8n.sh": "deploy/portal/n8n/aplicar_portal_n8n.sh",
    "revertir_portal_n8n.sh": "deploy/portal/n8n/revertir_portal_n8n.sh",
    "checks_013.sql": "deploy/portal/n8n/checks_013.sql",
    "haproxy.cfg.plantilla": "deploy/portal/n8n/haproxy.cfg.plantilla",
    "013_portal_v1.sql": "n8n/db/013_portal_v1.sql",
    "013_rollback.sql": "n8n/db/013_rollback.sql",
}
SERVIDOR = {
    "instalar_portal.sh": "deploy/portal/servidor/instalar_portal.sh",
    "revertir_portal.sh": "deploy/portal/servidor/revertir_portal.sh",
    "Dockerfile": "deploy/portal/servidor/Dockerfile",
    "Caddyfile.plantilla": "deploy/portal/servidor/Caddyfile.plantilla",
    "requirements.txt": "portal/requirements.txt",
}
TEXT = (".py", ".sh", ".sql", ".txt", ".html", ".css", ".plantilla", "Dockerfile")


def portal_app():
    """portal/app completo (código, plantillas y estilos), sin cachés."""
    base = os.path.join(ROOT, "portal", "app")
    for d, dirs, files in os.walk(base):
        dirs[:] = sorted(x for x in dirs if x != "__pycache__")
        for f in sorted(files):
            if not f.endswith((".pyc", ".pyo")):
                rel = os.path.relpath(os.path.join(d, f), ROOT).replace("\\", "/")
                yield "app/" + os.path.relpath(os.path.join(d, f), base).replace("\\", "/"), rel


def content(rel):
    with open(os.path.join(ROOT, rel), "rb") as f:
        data = f.read()
    if rel.endswith(TEXT):
        data = data.replace(b"\r\n", b"\n").rstrip(b"\n") + b"\n"
    return data


def build(dst, files):
    # reproducible: mismo contenido -> mismo sha256 (fechas a 0 en el tar y en la cabecera gzip)
    with open(dst, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for name, rel in files:
            data = content(rel)
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o755 if name.endswith(".sh") else 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    with open(dst, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    print(f"kit: {dst} ({len(files)} archivos) sha256 {digest}")


def main(dest):
    os.makedirs(dest, exist_ok=True)
    build(os.path.join(dest, "pegaso-kit-portal-n8n.tgz"), list(N8N.items()))
    build(os.path.join(dest, "pegaso-kit-portal-servidor.tgz"), list(SERVIDOR.items()) + list(portal_app()))


if __name__ == "__main__":
    main(sys.argv[1])
