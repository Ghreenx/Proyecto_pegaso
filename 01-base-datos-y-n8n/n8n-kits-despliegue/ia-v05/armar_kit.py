#!/usr/bin/env python3
"""Arma el kit de la cola IA v0.5 para el servidor n8n (todo en una carpeta, sin subcarpetas).
Uso: python3 deploy/n8n/ia-v05/armar_kit.py <destino.tgz | carpeta>
Antes regenera lo derivado: armar_prompt.py, armar_workflows.py y armar_probar_validador.py."""
import io
import os
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FILES = {
    "aplicar_011.sh": "deploy/n8n/ia-v05/aplicar_011.sh",
    "activar_v05.sh": "deploy/n8n/ia-v05/activar_v05.sh",
    "verificar_v05.sh": "deploy/n8n/ia-v05/verificar_v05.sh",
    "workflows.sh": "deploy/n8n/ia-v05/workflows.sh",
    "checks_011.sql": "deploy/n8n/ia-v05/checks_011.sql",
    "cerrar_v04.sql": "deploy/n8n/ia-v05/cerrar_v04.sql",
    "estado_cola.sql": "deploy/n8n/ia-v05/estado_cola.sql",
    "huellas.txt": "deploy/n8n/ia-v05/huellas.txt",
    "probar_validador.js": "deploy/n8n/ia-v05/probar_validador.js",
    "011_ai_queue_v05.sql": "n8n/db/011_ai_queue_v05.sql",
    "011_rollback.sql": "n8n/db/011_rollback.sql",
    "snapshot_prioridad.sql": "n8n/workflows/ia-v05/snapshot_prioridad.sql",
    "encolar.sql": "n8n/workflows/ia-v05/encolar.sql",
}


def content(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return (f.read().replace("\r\n", "\n").rstrip("\n") + "\n").encode("utf-8")


def main(dst):
    if dst.endswith(".tgz"):
        with tarfile.open(dst, "w:gz") as tar:
            for name, rel in FILES.items():
                data = content(rel)
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), 0o755 if name.endswith(".sh") else 0o644
                tar.addfile(info, io.BytesIO(data))
    else:
        os.makedirs(dst, exist_ok=True)
        for name, rel in FILES.items():
            with open(os.path.join(dst, name), "wb") as f:
                f.write(content(rel))
    print("kit:", dst, "(" + str(len(FILES)) + " archivos)")


if __name__ == "__main__":
    main(sys.argv[1])
