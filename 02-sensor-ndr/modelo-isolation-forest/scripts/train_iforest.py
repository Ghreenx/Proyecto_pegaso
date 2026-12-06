import csv
import joblib
import numpy as np

from sklearn.ensemble import IsolationForest

INPUT = "/opt/ndr/features_5m.csv"
OUTPUT = "/opt/ndr/iforest_p5_results.csv"
MODEL = "/opt/ndr/isolation_forest_p5.joblib"


# ============================================================
# FEATURES UTILIZADAS POR EL MODELO
# ============================================================

FEATURES = [
    "connection_count",

    "unique_dst_ips",
    "unique_dst_ports",

    "unique_p5_dst_ips",
    "unique_external_dst_ips",

    "p5_connections",
    "external_connections",

    "tcp_s0_count",
    "p5_tcp_s0_count",

    "unique_p5_s0_dst_ips",
    "unique_p5_s0_dst_ports",

    "external_tcp_s0_count",

    "bytes_out",
    "bytes_in",

    "packets_out",
    "packets_in",
]


# ============================================================
# CARGAR DATASET P5
# ============================================================

rows = []
X = []

with open(INPUT, newline="") as f:

    reader = csv.DictReader(f)

    for row in reader:

        # Primer modelo: solamente comportamiento originado en P5
        if row["src_zone"] != "p5":
            continue

        vector = []

        for feature in FEATURES:
            try:
                value = float(row[feature])
            except (ValueError, TypeError, KeyError):
                value = 0.0

            vector.append(value)

        rows.append(row)
        X.append(vector)


if len(X) < 10:
    raise SystemExit(
        f"ERROR: Muy pocos registros P5 para entrenar: {len(X)}"
    )

X = np.array(X, dtype=float)


# ============================================================
# ENTRENAR ISOLATION FOREST
# ============================================================

model = IsolationForest(
    n_estimators=200,
    contamination="auto",
    random_state=42,
    n_jobs=-1
)

model.fit(X)


# ============================================================
# CALCULAR ANOMALÍAS
# ============================================================

# score_samples:
# valores más bajos = comportamiento más anómalo
raw_scores = model.score_samples(X)

# decision_function:
# < 0 = considerado outlier por Isolation Forest
# >= 0 = considerado normal
decisions = model.decision_function(X)

predictions = model.predict(X)


# Convertimos el score únicamente para que:
# MAYOR valor = MAYOR anomalía
#
# NO es todavía un score de riesgo 0-100.
anomaly_scores = -raw_scores


# ============================================================
# GUARDAR MODELO
# ============================================================

joblib.dump(
    {
        "model": model,
        "features": FEATURES
    },
    MODEL
)


# ============================================================
# GUARDAR RESULTADOS
# ============================================================

fieldnames = [
    "window_start",
    "src_ip",
    "src_zone",

    "anomaly_score",
    "decision_function",
    "is_anomaly",
] + FEATURES


with open(OUTPUT, "w", newline="") as f:

    writer = csv.DictWriter(
        f,
        fieldnames=fieldnames
    )

    writer.writeheader()

    for i, row in enumerate(rows):

        result = {
            "window_start": row["window_start"],
            "src_ip": row["src_ip"],
            "src_zone": row["src_zone"],

            "anomaly_score": round(
                float(anomaly_scores[i]),
                6
            ),

            "decision_function": round(
                float(decisions[i]),
                6
            ),

            "is_anomaly": (
                1 if predictions[i] == -1 else 0
            ),
        }

        for feature in FEATURES:
            result[feature] = row[feature]

        writer.writerow(result)


# ============================================================
# RESUMEN
# ============================================================

total = len(rows)

anomalies = sum(
    1 for p in predictions
    if p == -1
)

print()
print("ISOLATION FOREST - P5")
print("=====================")
print(f"Registros analizados : {total}")
print(f"Features utilizadas  : {len(FEATURES)}")
print(f"Anomalías marcadas   : {anomalies}")
print(f"Modelo guardado      : {MODEL}")
print(f"Resultados           : {OUTPUT}")
print()


# ============================================================
# TOP 15 MÁS ANÓMALOS
# ============================================================

results = []

for i, row in enumerate(rows):

    results.append({
        "window": row["window_start"],
        "src_ip": row["src_ip"],
        "score": float(anomaly_scores[i]),
        "decision": float(decisions[i]),
        "anomaly": predictions[i] == -1,

        "connections": row["connection_count"],
        "p5_dst": row["unique_p5_dst_ips"],
        "ext_dst": row["unique_external_dst_ips"],

        "p5_s0": row["p5_tcp_s0_count"],
        "p5_s0_dst": row["unique_p5_s0_dst_ips"],
        "p5_s0_ports": row["unique_p5_s0_dst_ports"],
    })


# Mayor anomaly_score primero
results.sort(
    key=lambda x: x["score"],
    reverse=True
)


print("TOP 15 COMPORTAMIENTOS MÁS ANÓMALOS")
print()

print(
    f"{'window':25} "
    f"{'src_ip':16} "
    f"{'score':9} "
    f"{'IF':4} "
    f"{'conn':6} "
    f"{'p5dst':6} "
    f"{'extdst':7} "
    f"{'s0':5} "
    f"{'s0dst':6} "
    f"{'s0port':7}"
)

print("-" * 105)


for r in results[:15]:

    print(
        f"{r['window']:25} "
        f"{r['src_ip']:16} "
        f"{r['score']:<9.5f} "
        f"{'ANOM' if r['anomaly'] else 'OK':4} "
        f"{r['connections']:6} "
        f"{r['p5_dst']:6} "
        f"{r['ext_dst']:7} "
        f"{r['p5_s0']:5} "
        f"{r['p5_s0_dst']:6} "
        f"{r['p5_s0_ports']:7}"
    )
