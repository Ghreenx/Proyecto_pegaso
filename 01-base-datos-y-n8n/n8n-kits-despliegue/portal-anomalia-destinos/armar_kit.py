#!/usr/bin/env python3
"""Arma pegaso-kit-portal-anomalia-destinos.tgz (servidor n8n): migración 020, su reversión y sus comprobaciones.
La NDR nueva, el normalizador y el portal se despliegan con sus propios kits (ver GUIA.md).
Uso: python deploy/n8n/portal-anomalia-destinos/armar_kit.py <carpeta_destino>   (reproducible y con LF)"""
import gzip
import hashlib
import io
import os
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FILES = {
    "aplicar_020.sh": os.path.join(HERE, "aplicar_020.sh"),
    "checks_020.sql": os.path.join(HERE, "checks_020.sql"),
    "020_portal_anomalia_destinos.sql": os.path.join(ROOT, "n8n", "db", "020_portal_anomalia_destinos.sql"),
    "020_rollback.sql": os.path.join(ROOT, "n8n", "db", "020_rollback.sql"),
}


def main(dest):
    os.makedirs(dest, exist_ok=True)
    dst = os.path.join(dest, "pegaso-kit-portal-anomalia-destinos.tgz")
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
