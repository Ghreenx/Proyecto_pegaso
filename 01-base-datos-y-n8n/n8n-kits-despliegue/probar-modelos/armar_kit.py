#!/usr/bin/env python3
"""Arma el kit de la prueba de modelos locales para el servidor n8n.
Uso: python deploy/n8n/probar-modelos/armar_kit.py <carpeta_destino>
Antes regenera lo derivado: deploy/test/probar-modelos/armar_probar_modelos.py.
Kit reproducible (mismo contenido -> mismo sha256), finales de línea LF y permisos de ejecución en los .sh."""
import gzip
import hashlib
import io
import os
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = ["probar_modelos.sh", "probar_modelos.js", "muestra.sql"]


def content(path):
    with open(path, "rb") as f:
        return f.read().replace(b"\r\n", b"\n").rstrip(b"\n") + b"\n"


def main(dest):
    os.makedirs(dest, exist_ok=True)
    dst = os.path.join(dest, "pegaso-kit-probar-modelos.tgz")
    with open(dst, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for name in FILES:
            data = content(os.path.join(HERE, name))
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o755 if name.endswith(".sh") else 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    with open(dst, "rb") as f:
        print(f"{dst} sha256 {hashlib.sha256(f.read()).hexdigest()}")


if __name__ == "__main__":
    main(sys.argv[1])
