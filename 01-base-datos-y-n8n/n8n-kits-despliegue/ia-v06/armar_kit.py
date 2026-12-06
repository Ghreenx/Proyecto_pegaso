#!/usr/bin/env python3
"""Arma el kit de la IA v0.6 (Groq con respaldo local) para el servidor n8n y deja junto a él el workflow para importar.
Uso: python deploy/n8n/ia-v06/armar_kit.py <carpeta_destino>
Antes regenera lo derivado: n8n/workflows/ia-v06/armar_workflow.py y deploy/test/ia-v06/armar_probar_v06.py.
Kit reproducible (mismo contenido -> mismo sha256), finales de línea LF y permisos de ejecución en los .sh."""
import gzip
import hashlib
import io
import os
import shutil
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FILES = ["preparar_v06.sh", "verificar_v06.sh", "huellas.txt", "probar_v06.js", "medir_volumen.sql", "estado_v06.sql"]
WORKFLOW = os.path.join(ROOT, "n8n", "workflows", "ia-v06", "pegaso-analizar-cola-ia-v0-6.json")


def content(path):
    with open(path, "rb") as f:
        return f.read().replace(b"\r\n", b"\n").rstrip(b"\n") + b"\n"


def main(dest):
    os.makedirs(dest, exist_ok=True)
    dst = os.path.join(dest, "pegaso-kit-ia-v06.tgz")
    with open(dst, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for name in FILES:
            data = content(os.path.join(HERE, name))
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o755 if name.endswith(".sh") else 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    wf = os.path.join(dest, os.path.basename(WORKFLOW))
    shutil.copyfile(WORKFLOW, wf)
    for path in (dst, wf):
        with open(path, "rb") as f:
            print(f"{path} sha256 {hashlib.sha256(f.read()).hexdigest()}")


if __name__ == "__main__":
    main(sys.argv[1])
