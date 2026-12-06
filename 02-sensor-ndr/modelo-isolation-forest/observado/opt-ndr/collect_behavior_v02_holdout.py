#!/usr/bin/env python3

import csv
import subprocess
from pathlib import Path
from datetime import datetime


TRAIN = Path(
    "/opt/ndr/features_5m_v01_replay.csv"
)

BUILDER = Path(
    "/opt/ndr/build_features_temporal_validation.py"
)

CURRENT = Path(
    "/opt/ndr/features_temporal_validation.csv"
)

HOLDOUT = Path(
    "/opt/ndr/validation/behavior_v02/"
    "temporal_holdout.csv"
)


KEY_FIELDS = [
    "window_start",
    "src_ip",
    "src_zone",
]


def load_rows(path):
    with open(path, newline="") as f:
        return list(
            csv.DictReader(f)
        )


# ============================================================
# GENERAR FEATURES ACTUALES
# ============================================================

subprocess.run(
    [
        "python3",
        str(BUILDER)
    ],
    check=True
)


# ============================================================
# OBTENER LIMITE DEL TRAINING
# ============================================================

train = [
    row
    for row in load_rows(TRAIN)
    if row.get("src_zone") == "p5"
]

train_max = max(
    datetime.fromisoformat(
        row["window_start"]
    )
    for row in train
)


# ============================================================
# TOMAR SOLO OBSERVACIONES POST-TRAINING
# ============================================================

current = [
    row
    for row in load_rows(CURRENT)
    if (
        row.get("src_zone") == "p5"
        and
        datetime.fromisoformat(
            row["window_start"]
        ) > train_max
    )
]


# ============================================================
# CARGAR HOLDOUT EXISTENTE
# ============================================================

existing = []

if HOLDOUT.exists():
    existing = load_rows(HOLDOUT)


# ============================================================
# MERGE DEDUPLICADO
# ============================================================

merged = {}

for row in existing + current:

    key = tuple(
        row.get(field, "")
        for field in KEY_FIELDS
    )

    merged[key] = row


rows = sorted(
    merged.values(),
    key=lambda row: (
        row["window_start"],
        row["src_ip"],
        row["src_zone"],
    )
)


if not rows:
    raise SystemExit(
        "No existen observaciones post-training."
    )


# ============================================================
# GUARDAR
# ============================================================

HOLDOUT.parent.mkdir(
    parents=True,
    exist_ok=True
)

fieldnames = list(
    rows[0].keys()
)

with open(
    HOLDOUT,
    "w",
    newline=""
) as f:

    writer = csv.DictWriter(
        f,
        fieldnames=fieldnames
    )

    writer.writeheader()
    writer.writerows(rows)


# ============================================================
# RESUMEN
# ============================================================

windows = sorted({
    row["window_start"]
    for row in rows
})

hosts = {
    row["src_ip"]
    for row in rows
}


print(
    "behavior_v02_holdout "
    f"rows={len(rows)} "
    f"windows={len(windows)} "
    f"hosts={len(hosts)} "
    f"from={windows[0]} "
    f"to={windows[-1]}"
)
