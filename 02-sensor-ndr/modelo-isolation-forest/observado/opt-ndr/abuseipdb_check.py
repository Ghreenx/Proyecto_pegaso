import os
import sys
import json
import time
import ipaddress
import urllib.parse
import urllib.request
import urllib.error

CACHE_FILE = "/opt/ndr/abuseipdb_cache.json"
CACHE_TTL = 86400  # 24 horas

API_URL = "https://api.abuseipdb.com/api/v2/check"


def load_cache():
    try:
        with open(CACHE_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_cache(cache):
    with open(CACHE_FILE, "w") as f:
        json.dump(cache, f, indent=4)


def check_ip(ip):
    api_key = os.getenv("ABUSEIPDB_API_KEY")

    if not api_key:
        raise SystemExit(
            "ERROR: ABUSEIPDB_API_KEY no está cargada."
        )

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise SystemExit("ERROR: IP inválida.")

    if not addr.is_global:
        raise SystemExit(
            "ERROR: solo consultaremos IP públicas globales."
        )

    cache = load_cache()
    now = int(time.time())

    cached = cache.get(ip)

    if cached:
        age = now - cached.get("cached_at", 0)

        if age < CACHE_TTL:
            print("FUENTE: CACHE")
            return cached["data"]

    params = urllib.parse.urlencode({
        "ipAddress": ip,
        "maxAgeInDays": 90,
        "verbose": ""
    })

    url = f"{API_URL}?{params}"

    request = urllib.request.Request(
        url,
        headers={
            "Key": api_key,
            "Accept": "application/json"
        }
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=15
        ) as response:

            body = response.read().decode()
            result = json.loads(body)

    except urllib.error.HTTPError as e:
        error_body = e.read().decode(
            errors="replace"
        )

        print("HTTP ERROR:", e.code)
        print(error_body)
        raise SystemExit(1)

    except urllib.error.URLError as e:
        print("ERROR DE CONEXION:", e)
        raise SystemExit(1)

    data = result.get("data", {})

    cache[ip] = {
        "cached_at": now,
        "data": data
    }

    save_cache(cache)

    print("FUENTE: ABUSEIPDB")

    return data


if len(sys.argv) != 2:
    raise SystemExit(
        f"Uso: {sys.argv[0]} <IP>"
    )


ip = sys.argv[1]
data = check_ip(ip)


print()
print("THREAT INTELLIGENCE - ABUSEIPDB")
print("===============================")

print("IP                  :", data.get("ipAddress"))
print(
    "Abuse confidence    :",
    data.get("abuseConfidenceScore")
)
print(
    "Total reports       :",
    data.get("totalReports")
)
print(
    "Distinct users      :",
    data.get("numDistinctUsers")
)
print(
    "Last reported       :",
    data.get("lastReportedAt")
)
print(
    "Whitelisted         :",
    data.get("isWhitelisted")
)
print(
    "Country             :",
    data.get("countryCode")
)
print(
    "Usage type          :",
    data.get("usageType")
)
print(
    "ISP                 :",
    data.get("isp")
)
print(
    "Domain              :",
    data.get("domain")
)
