import base64
import json
import re
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote, quote

import requests


VERSION = "9.2"

TEST_URLS = {
    "google": ("https://www.gstatic.com/generate_204", (204,)),
    "telegram": ("https://web.telegram.org/", (200, 301, 302, 307, 308)),
    "youtube": ("https://www.youtube.com/generate_204", (204,)),
}

REQUIRED_SITES = ("google", "telegram")

IP_SERVICES = (
    "http://ip-api.com/json/?fields=status,message,country,countryCode,query",
    "https://ipwho.is/",
)

# Разрешённые протоколы: vless и hysteria2 (vmess, ss, trojan отключены)
ALLOWED_PROTOCOLS = ("vless", "hysteria2")

# Неохотная проверка США: максимум US-серверов на один прогон
MAX_US_CHECKS = 15
_US_LOCK = threading.Lock()
_US_CHECKED_COUNT = 0

TIMEOUT = 8
START_TIMEOUT = 5
RETRIES = 2
RETRY_DELAY = 0.5
STABILITY_CHECKS = 1

WORKERS = 10
SING_BOX = "sing-box"

COUNTRIES = {
    "DE": ("🇩🇪", "Германия"),
    "RU": ("🇷🇺", "Россия"),
    "US": ("🇺🇸", "США"),
    "PL": ("🇵🇱", "Польша"),
    "NL": ("🇳🇱", "Нидерланды"),
    "FR": ("🇫🇷", "Франция"),
    "MF": ("🇲🇫", "Сен-Мартен"),
    "UA": ("🇺🇦", "Украина"),
    "TR": ("🇹🇷", "Турция"),
    "RS": ("🇷🇸", "Сербия"),
    "NO": ("🇳🇴", "Норвегия"),
    "MX": ("🇲🇽", "Мексика"),
    "LV": ("🇱🇻", "Латвия"),
    "IR": ("🇮🇷", "Иран"),
    "FI": ("🇫🇮", "Финляндия"),
    "EE": ("🇪🇪", "Эстония"),
    "CZ": ("🇨🇿", "Чехия"),
    "DK": ("🇩🇰", "Дания"),
    "BY": ("🇧🇾", "Беларусь"),
    "CN": ("🇨🇳", "Китай"),
    "BG": ("🇧🇬", "Болгария"),
    "AT": ("🇦🇹", "Австрия"),
    "JP": ("🇯🇵", "Япония"),
    "LT": ("🇱🇹", "Литва"),
    "CH": ("🇨🇭", "Швейцария"),
    "RO": ("🇷🇴", "Румыния"),
    "MD": ("🇲🇩", "Молдова"),
    "CY": ("🇨🇾", "Кипр"),
    "GB": ("🇬🇧", "Великобритания"),
    "KR": ("🇰🇷", "Южная Корея"),
    "CA": ("🇨🇦", "Канада"),
    "NE": ("🇳🇪", "Нигер"),
    "BR": ("🇧🇷", "Бразилия"),
    "AU": ("🇦🇺", "Австралия"),
    "IT": ("🇮🇹", "Италия"),
    "ES": ("🇪🇸", "Испания"),
    "SE": ("🇸🇪", "Швеция"),
    "SG": ("🇸🇬", "Сингапур"),
    "HK": ("🇭🇰", "Гонконг"),
    "IN": ("🇮🇳", "Индия"),
    "IL": ("🇮🇱", "Израиль"),
    "KZ": ("🇰🇿", "Казахстан"),
    "GE": ("🇬🇪", "Грузия"),
    "AM": ("🇦🇲", "Армения"),
    "AZ": ("🇦🇿", "Азербайджан"),
    "HU": ("🇭🇺", "Венгрия"),
    "SK": ("🇸🇰", "Словакия"),
    "BE": ("🇧🇪", "Бельгия"),
    "IE": ("🇮🇪", "Ирландия"),
    "PT": ("🇵🇹", "Португалия"),
    "GR": ("🇬🇷", "Греция"),
    "AE": ("🇦🇪", "ОАЭ"),
    "TW": ("🇹🇼", "Тайвань"),
}


def reset_us_counter():
    global _US_CHECKED_COUNT
    with _US_LOCK:
        _US_CHECKED_COUNT = 0


def _looks_like_us(link, host):
    low_link = (link or "").lower()
    low_host = (host or "").lower()
    if low_host.endswith(".us"):
        return True
    if re.search(r"(?:^|[\s_\-|/])(us|usa|сша)(?:$|[\s_\-|/])", unquote(low_link)):
        return True
    return False


def _reserve_us_slot():
    global _US_CHECKED_COUNT
    if MAX_US_CHECKS <= 0:
        return False
    with _US_LOCK:
        if _US_CHECKED_COUNT >= MAX_US_CHECKS:
            return False
        _US_CHECKED_COUNT += 1
        return True


def decode_b64(value):
    value = (value or "").strip()
    value += "=" * (-len(value) % 4)
    for altchars in (b"-_", b"+/"):
        try:
            decoded = base64.b64decode(value, altchars=altchars, validate=False)
            return decoded.decode("utf-8", errors="ignore")
        except Exception:
            continue
    return ""


def first(params, *keys, default=""):
    for key in keys:
        values = params.get(key)
        if values and values[0]:
            return values[0]
    return default


def is_true(value):
    return str(value).strip().lower() in ("1", "true", "yes")


def check_port(port):
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    return port


def country_flag(code):
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code.upper())


def country_label(code, api_name=None):
    if not code:
        return None
    code = code.upper()
    if code in COUNTRIES:
        return COUNTRIES[code]
    if re.fullmatch(r"[A-Z]{2}", code):
        return country_flag(code), api_name or code
    return None


def tls_config(params, default_server_name=""):
    security = first(params, "security").lower()
    if security not in ("tls", "reality"):
        return {}

    sni = first(params, "sni", "serverName") or default_server_name
    tls = {"enabled": True}
    if sni:
        tls["server_name"] = sni

    alpn = first(params, "alpn")
    if alpn:
        tls["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]

    if is_true(first(params, "allowInsecure", "insecure", default="false")):
        tls["insecure"] = True

    fingerprint = first(params, "fp")

    if security == "reality":
        public_key = first(params, "pbk", "publicKey", "pk")
        if not public_key:
            raise ValueError("Reality without public key")
        tls["reality"] = {
            "enabled": True,
            "public_key": public_key,
            "short_id": first(params, "sid", "shortId"),
        }
        fingerprint = fingerprint or "chrome"

    if fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}

    return {"tls": tls}


def transport_config(params):
    kind = first(params, "type", default="tcp").lower()
    if kind in ("tcp", "raw", "none"):
        return {}

    path = first(params, "path", default="/")
    host = first(params, "host")

    if kind == "ws":
        result = {"type": "ws", "path": path, "headers": {}}
        if host:
            result["headers"]["Host"] = host
        return {"transport": result}

    if kind == "grpc":
        service = first(params, "serviceName", "service_name")
        return {"transport": {"type": "grpc", "service_name": service}}

    if kind == "httpupgrade":
        result = {"type": "httpupgrade", "path": path}
        if host:
            result["host"] = host
        return {"transport": result}

    if kind in ("http", "h2"):
        result = {"type": "http", "path": path}
        if host:
            result["host"] = [host]
        return {"transport": result}

    if kind == "quic":
        return {"transport": {"type": "quic"}}

    raise ValueError(f"Unsupported transport: {kind}")


def parse_link(link):
    link = link.strip()
    scheme = link.split("://", 1)[0].lower()
    if scheme == "hy2":
        scheme = "hysteria2"

    if scheme not in ALLOWED_PROTOCOLS:
        raise ValueError(f"Protocol disabled/unsupported: {scheme}")

    parsed = urlsplit(link)
    params = parse_qs(parsed.query)
    host = parsed.hostname

    if not host or not parsed.port:
        raise ValueError("Missing server address or port")
    port = check_port(parsed.port)

    username = unquote(parsed.username or "")
    password = unquote(parsed.password or "")

    if scheme == "vless":
        if not username:
            raise ValueError("VLESS without UUID")
        if first(params, "encryption", default="none").lower() != "none":
            raise ValueError("VLESS encryption is not supported")
        outbound = {
            "type": "vless",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "uuid": username,
        }
        flow = first(params, "flow")
        if flow:
            outbound["flow"] = flow
        outbound.update(tls_config(params, host))
        outbound.update(transport_config(params))
        return outbound

    if scheme == "hysteria2":
        secret = password or username
        if not secret:
            raise ValueError("Hysteria2 without password")
        tls = {"enabled": True, "server_name": first(params, "sni") or host}
        if is_true(first(params, "insecure", "allowInsecure", default="0")):
            tls["insecure"] = True
        alpn = first(params, "alpn")
        if alpn:
            tls["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]

        outbound = {
            "type": "hysteria2",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "password": secret,
            "tls": tls,
        }
        obfs = first(params, "obfs").lower()
        if obfs:
            if obfs != "salamander":
                raise ValueError(f"Unsupported obfs: {obfs}")
            outbound["obfs"] = {
                "type": "salamander",
                "password": first(params, "obfs-password", "obfs_password"),
            }
        return outbound

    raise ValueError(f"Unsupported protocol: {scheme}")


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(port, process):
    deadline = time.time() + START_TIMEOUT
    while time.time() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def stop_process(process):
    if not process or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def parse_ip_data(data):
    if data.get("status") == "success":
        return data.get("query"), data.get("country"), data.get("countryCode")
    if data.get("success") is True:
        return data.get("ip"), data.get("country"), data.get("country_code")
    return None


def check_ip(proxy):
    result = {"ip": None, "country": None, "country_code": None}
    session = requests.Session()
    session.trust_env = False
    try:
        for url in IP_SERVICES:
            try:
                response = session.get(url, proxies={"http": proxy, "https": proxy}, timeout=TIMEOUT)
                parsed = parse_ip_data(response.json())
            except Exception:
                continue
            if not parsed:
                continue
            ip, country, code = parsed
            code = (code or "").upper()
            if re.fullmatch(r"[A-Z]{2}", code):
                result.update(ip=ip, country=country, country_code=code)
                break
    finally:
        session.close()
    return result


def make_server_name(outbound, country_code=None, country_name=None):
    protocol = outbound["type"].upper()
    label = country_label(country_code, country_name)
    if label:
        flag, country = label
        return f"{flag} {country} | {protocol}"
    return f"🌐 Неизвестно | {protocol}"


def rename_link(link, name):
    base_link = link.split("#", 1)[0]
    return f"{base_link}#{quote(name)}"


def test_endpoint(session, url, proxies, ok_statuses=(204,), retries=None):
    attempts = RETRIES if retries is None else retries
    for attempt in range(attempts):
        try:
            start_time = time.time()
            response = session.get(
                url,
                proxies=proxies,
                headers={"Connection": "close"},
                timeout=TIMEOUT,
                allow_redirects=False,
            )
            ping_ms = int((time.time() - start_time) * 1000)
            if response.status_code in ok_statuses:
                return True, ping_ms
        except requests.RequestException:
            pass
        if attempt + 1 < attempts and RETRY_DELAY > 0:
            time.sleep(RETRY_DELAY)
    return False, None


def check_link(link):
    results = {
        "working": False,
        "google": False,
        "telegram": False,
        "sites": {},
        "ping": None,
        "ip": None,
        "country": None,
        "country_code": None,
        "server_name": None,
        "link": link,
        "protocol": None,
        "host": None,
        "port": None,
        "error": None,
    }
    process = None
    session = requests.Session()
    session.trust_env = False

    try:
        outbound = parse_link(link)
        results["protocol"] = outbound["type"]
        results["host"] = outbound["server"]
        results["port"] = outbound["server_port"]

        if _looks_like_us(link, outbound["server"]) and not _reserve_us_slot():
            results["country_code"] = "US"
            results["error"] = "US skipped (reluctant US check limit reached)"
            return results

        port = get_free_port()
        config = {
            "log": {"level": "error"},
            "inbounds": [{"type": "mixed", "tag": "local-in", "listen": "127.0.0.1", "listen_port": port}],
            "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
            "route": {"final": "proxy"},
        }

        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")

            try:
                process = subprocess.Popen(
                    [SING_BOX, "run", "-c", str(config_path)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except FileNotFoundError:
                raise RuntimeError("sing-box not found (check SING_BOX path)")

            try:
                if not wait_for_port(port, process):
                    raise RuntimeError("sing-box did not start")

                proxy = f"http://127.0.0.1:{port}"
                proxies = {"http": proxy, "https": proxy}

                sites = {}
                url, statuses = TEST_URLS["google"]
                ok, ping = test_endpoint(session, url, proxies, statuses)
                results["ping"] = ping

                if ok and STABILITY_CHECKS > 0:
                    for _ in range(STABILITY_CHECKS):
                        time.sleep(0.3)
                        again, _ping = test_endpoint(session, url, proxies, statuses, retries=1)
                        if not again:
                            ok = False
                            break
                sites["google"] = ok

                if ok:
                    for name, (url, statuses) in TEST_URLS.items():
                        if name != "google":
                            sites[name], _ = test_endpoint(session, url, proxies, statuses)

                results["sites"] = sites
                results["google"] = sites.get("google", False)
                results["telegram"] = sites.get("telegram", False)
                results["working"] = all(sites.get(name) for name in REQUIRED_SITES)

                if results["working"]:
                    ip_info = check_ip(proxy)
                    results.update(ip_info)
                    if (results.get("country_code") or "").upper() == "US" and not _reserve_us_slot():
                        results["working"] = False
                        results["error"] = "US skipped after GeoIP (limit reached)"
                        return results

                results["server_name"] = make_server_name(
                    outbound, results.get("country_code"), results.get("country")
                )
                if results.get("country_code"):
                    results["link"] = rename_link(link, results["server_name"])
            finally:
                stop_process(process)
    except Exception as error:
        results["error"] = str(error)[:250]
    finally:
        stop_process(process)
        session.close()

    return results


def check_links_parallel(links, max_workers=WORKERS):
    reset_us_counter()
    items = list(links)
    out = [None] * len(items)
    with ThreadPoolExecutor(max_workers=max(1, int(max_workers))) as pool:
        futures = {pool.submit(check_link, link): idx for idx, link in enumerate(items)}
        for fut in as_completed(futures):
            idx = futures[fut]
            try:
                out[idx] = fut.result()
            except Exception as error:
                out[idx] = {"working": False, "link": items[idx], "error": str(error)[:250]}
    return out
