import csv
import os
import ipaddress
import requests

CACHE_FILE = "logs/ip_geo_cache.csv"


def initialize_geo_cache():
    os.makedirs("logs", exist_ok=True)

    if not os.path.exists(CACHE_FILE):
        with open(CACHE_FILE, mode="w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["ip", "country", "region", "city", "lat", "lon"])


def is_public_ip(ip: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_global
    except Exception:
        return False


def load_geo_cache():
    initialize_geo_cache()
    cache = {}

    with open(CACHE_FILE, mode="r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cache[row["ip"]] = row

    return cache


def save_geo_result(ip, country, region, city, lat, lon):
    with open(CACHE_FILE, mode="a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([ip, country, region, city, lat, lon])


def lookup_ip_geolocation(ip: str):
    if not ip or ip == "N/A":
        return None

    if not is_public_ip(ip):
        return None

    cache = load_geo_cache()
    if ip in cache:
        row = cache[ip]
        try:
            return {
                "ip": ip,
                "country": row["country"],
                "region": row["region"],
                "city": row["city"],
                "lat": float(row["lat"]),
                "lon": float(row["lon"]),
            }
        except Exception:
            return None

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,lat,lon,query"
        response = requests.get(url, timeout=5)
        data = response.json()

        if data.get("status") != "success":
            return None

        result = {
            "ip": ip,
            "country": data.get("country", ""),
            "region": data.get("regionName", ""),
            "city": data.get("city", ""),
            "lat": data.get("lat"),
            "lon": data.get("lon"),
        }

        if result["lat"] is not None and result["lon"] is not None:
            save_geo_result(
                ip,
                result["country"],
                result["region"],
                result["city"],
                result["lat"],
                result["lon"]
            )
            return result

    except Exception:
        return None

    return None