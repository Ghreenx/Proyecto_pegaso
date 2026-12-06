import os
import json
import time
import ipaddress
import urllib.parse
import urllib.request
import urllib.error

INPUT = "/opt/ndr/ti_unique_ips.json"
CACHE_FILE = "/opt/ndr/abuseipdb_cache.json"
OUTPUT = "/opt/ndr/ti_enriched.json"

API_URL = "https://api.abuseipdb.com/api/v2/check"
CACHE_TTL = 86400  # 24 horas
DELAY = 0.25       # pausa entre consultas nuevas


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def save_cache(cache):
    with open(CACHE_FILE, "w") as f:
        json.dump(cache, f, indent=4)


def valid_public_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_global
    except ValueError:
        return False


def query_abuseipdb(ip, api_key):
    params = urllib.parse.urlencode({
        "ipAddress": ip,
        "maxAgeInDays": 90,
        "verbose": ""
    })

    request = urllib.request.Request(
        f"{API_URL}?{params}",
        headers={
            "Key": api_key,
            "Accept": "application/json"
        }
    )

    with urllib.request.urlopen(
        request,
        timeout=20
    ) as response:

        body = response.read().decode()
        return json.loads(body).get("data", {})


api_key = os.getenv("ABUSEIPDB_API_KEY")

if not api_key:
    raise SystemExit(
        "ERROR: ABUSEIPDB_API_KEY no está cargada."
    )


candidates = load_json(INPUT, [])
cache = load_json(CACHE_FILE, {})

now = int(time.time())

results = []

api_queries = 0
cache_hits = 0
errors = 0


print()
print("ENRIQUECIMIENTO THREAT INTELLIGENCE")
print("===================================")
print(f"IPs candidatas: {len(candidates)}")
print()


for index, item in enumerate(candidates, start=1):

    ip = item.get("ip")

    if not ip or not valid_public_ip(ip):
        continue

    data = None
    source = None

    cached = cache.get(ip)

    if cached:
        age = now - int(
            cached.get("cached_at", 0)
        )

        if age < CACHE_TTL:
            data = cached.get("data", {})
            source = "cache"
            cache_hits += 1

    if data is None:

        try:
            data = query_abuseipdb(
                ip,
                api_key
            )

            cache[ip] = {
                "cached_at": int(time.time()),
                "data": data
            }

            # Guardamos después de cada consulta
            # para no perder resultados si se interrumpe.
            save_cache(cache)

            api_queries += 1
            source = "api"

            time.sleep(DELAY)

        except urllib.error.HTTPError as e:

            errors += 1

            print(
                f"[{index}/{len(candidates)}] "
                f"{ip} HTTP {e.code}"
            )

            continue

        except Exception as e:

            errors += 1

            print(
                f"[{index}/{len(candidates)}] "
                f"{ip} ERROR: {e}"
            )

            continue

    enriched = dict(item)

    enriched["threat_intel"] = {
        "provider": "AbuseIPDB",
        "source": source,

        "abuse_confidence_score":
            data.get("abuseConfidenceScore"),

        "total_reports":
            data.get("totalReports"),

        "distinct_users":
            data.get("numDistinctUsers"),

        "last_reported_at":
            data.get("lastReportedAt"),

        "is_whitelisted":
            data.get("isWhitelisted"),

        "country_code":
            data.get("countryCode"),

        "usage_type":
            data.get("usageType"),

        "isp":
            data.get("isp"),

        "domain":
            data.get("domain")
    }

    results.append(enriched)

    print(
        f"[{index:3}/{len(candidates)}] "
        f"{ip:16} "
        f"score={str(data.get('abuseConfidenceScore')):3} "
        f"reports={str(data.get('totalReports')):5} "
        f"via={source}"
    )


with open(OUTPUT, "w") as f:
    json.dump(
        results,
        f,
        indent=4
    )


print()
print("RESUMEN")
print("=======")
print(f"Resultados guardados : {len(results)}")
print(f"Consultas API nuevas : {api_queries}")
print(f"Resultados de cache  : {cache_hits}")
print(f"Errores               : {errors}")
print(f"Archivo               : {OUTPUT}")


reported = [
    r for r in results
    if int(
        r["threat_intel"].get(
            "total_reports"
        ) or 0
    ) > 0
]

reported.sort(
    key=lambda r: (
        int(
            r["threat_intel"].get(
                "abuse_confidence_score"
            ) or 0
        ),
        int(
            r["threat_intel"].get(
                "total_reports"
            ) or 0
        )
    ),
    reverse=True
)


print()
print("IPs CON REPORTES EN ABUSEIPDB")
print("=============================")

if not reported:
    print("Ninguna IP consultada tiene reportes.")
else:

    print(
        f"{'IP':16} "
        f"{'SCORE':6} "
        f"{'REPORTS':8} "
        f"{'ISP'}"
    )

    print("-" * 70)

    for r in reported[:20]:

        ti = r["threat_intel"]

        print(
            f"{r['ip']:16} "
            f"{str(ti.get('abuse_confidence_score')):<6} "
            f"{str(ti.get('total_reports')):<8} "
            f"{ti.get('isp')}"
        )
