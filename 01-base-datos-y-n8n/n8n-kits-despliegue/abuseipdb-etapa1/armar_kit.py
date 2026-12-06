#!/usr/bin/env python3
"""Arma lo que necesita Leonardo para la etapa 1 de AbuseIPDB (A0, A1-A3, A5, A7, A8):
  pegaso-kit-abuseipdb-etapa1.tgz        servidor n8n: 014 (aplicar/revertir) y verificación de Destination Discovery v2
  pegaso-destination-discovery-v2.json   para importar en n8n (sin publicar)
El kit del portal se arma aparte: python deploy/portal/armar_kits.py <carpeta_destino>
Uso: python deploy/n8n/abuseipdb-etapa1/armar_kit.py <carpeta_destino>   (antes: armar_workflow.py y armar_probar_a7.py)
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
    "aplicar_014.sh": os.path.join(HERE, "aplicar_014.sh"),
    "checks_014.sql": os.path.join(HERE, "checks_014.sql"),
    "014_portal_abuseipdb.sql": os.path.join(ROOT, "n8n", "db", "014_portal_abuseipdb.sql"),
    "014_rollback.sql": os.path.join(ROOT, "n8n", "db", "014_rollback.sql"),
    "verificar_discovery_v2.sh": os.path.join(HERE, "verificar_discovery_v2.sh"),
    "huellas.txt": os.path.join(HERE, "huellas.txt"),
    "huellas_base.txt": os.path.join(HERE, "huellas_base.txt"),
    "probar_a7.js": os.path.join(HERE, "probar_a7.js"),
}
WORKFLOW = os.path.join(ROOT, "n8n", "workflows", "abuseipdb-a7", "pegaso-destination-discovery-v2.json")


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main(dest):
    os.makedirs(dest, exist_ok=True)
    dst = os.path.join(dest, "pegaso-kit-abuseipdb-etapa1.tgz")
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
