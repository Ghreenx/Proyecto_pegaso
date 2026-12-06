#!/usr/bin/env python3
"""Arma pegaso-kit-portal-anomalia-percentil.tgz (servidor n8n): migración 019, su reversión y sus comprobaciones.
El portal se actualiza con el kit de siempre: python deploy/portal/armar_kits.py <carpeta_destino>
Uso: python deploy/n8n/portal-anomalia-percentil/armar_kit.py <carpeta_destino>   (reproducible y con LF)"""
import gzip
import hashlib
import io
import os
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FILES = {
    "aplicar_019.sh": os.path.join(HERE, "aplicar_019.sh"),
    "checks_019.sql": os.path.join(HERE, "checks_019.sql"),
    "019_portal_anomalia_percentil.sql": os.path.join(ROOT, "n8n", "db", "019_portal_anomalia_percentil.sql"),
    "019_rollback.sql": os.path.join(ROOT, "n8n", "db", "019_rollback.sql"),
}


def main(dest):
    os.makedirs(dest, exist_ok=True)
    dst = os.path.join(dest, "pegaso-kit-portal-anomalia-percentil.tgz")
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
