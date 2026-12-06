#!/usr/bin/env python3
"""Arma el kit de la carga programada de IOC (servidor n8n): pegaso-kit-carga-ti.tgz.
Uso: python deploy/ti/feeds/armar_kit.py <carpeta_destino>
Incluye el gestor de feeds del repositorio (n8n/ti/pegaso_ti_feed_manager.py). Reproducible, con LF y permisos."""
import gzip
import hashlib
import io
import os
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FILES = {name: os.path.join(HERE, name) for name in
         ("programar_ti.sh", "revertir_ti.sh", "pegaso-ti-feed.service", "pegaso-ti-feed.timer", "estado_ti.sql")}
FILES["pegaso_ti_feed_manager.py"] = os.path.join(ROOT, "n8n", "ti", "pegaso_ti_feed_manager.py")


def main(dest):
    os.makedirs(dest, exist_ok=True)
    dst = os.path.join(dest, "pegaso-kit-carga-ti.tgz")
    with open(dst, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for name, path in FILES.items():
            with open(path, "rb") as f:
                data = f.read().replace(b"\r\n", b"\n").rstrip(b"\n") + b"\n"
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o755 if name.endswith(".sh") else 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    with open(dst, "rb") as f:
        print(f"kit: {dst} ({len(FILES)} archivos) sha256 {hashlib.sha256(f.read()).hexdigest()}")


if __name__ == "__main__":
    main(sys.argv[1])
