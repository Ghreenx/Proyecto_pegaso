#!/usr/bin/env python3
"""Arma pegaso-kit-normalizador-anomalia.tgz (servidor Wazuh/pipeline): el normalizador que pasa
los destinos y puertos de la anomalía a extensions.behavioral.
Uso: python deploy/wazuh/normalizador-anomalia/armar_kit.py <carpeta_destino>   (reproducible y con LF)"""
import gzip
import hashlib
import io
import os
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FILES = {
    "instalar_normalizador.sh": os.path.join(HERE, "instalar_normalizador.sh"),
    "GUIA.md": os.path.join(HERE, "GUIA.md"),
    "pegaso_normalizer.py": os.path.join(ROOT, "wazuh", "normalizer", "pegaso_normalizer.py"),
}


def main(dest):
    os.makedirs(dest, exist_ok=True)
    dst = os.path.join(dest, "pegaso-kit-normalizador-anomalia.tgz")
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
