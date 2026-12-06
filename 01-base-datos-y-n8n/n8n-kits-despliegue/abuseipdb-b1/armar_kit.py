#!/usr/bin/env python3
"""Arma lo que necesita Leonardo para B1 (reparto del cupo de AbuseIPDB):
  pegaso-kit-abuseipdb-b1.tgz            servidor n8n: 016 (aplicar/revertir) y verificación de Destination Discovery v3
  pegaso-destination-discovery-v3.json   para importar en n8n (sin publicar)
Uso: python deploy/n8n/abuseipdb-b1/armar_kit.py <carpeta_destino>   (antes: armar_workflow.py y armar_probar_b1.py)
Reproducible y con LF."""
import gzip
import hashlib
import io
import os
import shutil
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FILES = {
    "aplicar_016.sh": os.path.join(HERE, "aplicar_016.sh"),
    "checks_016.sql": os.path.join(HERE, "checks_016.sql"),
    "016_ti_lookup_queue.sql": os.path.join(ROOT, "n8n", "db", "016_ti_lookup_queue.sql"),
    "016_rollback.sql": os.path.join(ROOT, "n8n", "db", "016_rollback.sql"),
    "verificar_discovery_v3.sh": os.path.join(HERE, "verificar_discovery_v3.sh"),
    "huellas.txt": os.path.join(HERE, "huellas.txt"),
    "huellas_base.txt": os.path.join(HERE, "huellas_base.txt"),
    "probar_b1.js": os.path.join(HERE, "probar_b1.js"),
}
WORKFLOW = os.path.join(ROOT, "n8n", "workflows", "abuseipdb-b1", "pegaso-destination-discovery-v3.json")


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main(dest):
    os.makedirs(dest, exist_ok=True)
    dst = os.path.join(dest, "pegaso-kit-abuseipdb-b1.tgz")
    with open(dst, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for name, path in FILES.items():
            with open(path, "rb") as f:
                data = f.read().replace(b"\r\n", b"\n").rstrip(b"\n") + b"\n"
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o755 if name.endswith(".sh") else 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    print(f"kit: {dst} ({len(FILES)} archivos) sha256 {sha(dst)}")
    wf = os.path.join(dest, os.path.basename(WORKFLOW))
    shutil.copyfile(WORKFLOW, wf)
    print(f"workflow: {wf} sha256 {sha(wf)}")


if __name__ == "__main__":
    main(sys.argv[1])
