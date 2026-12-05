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


# ==================================================
# FLOGGER VPN CHECKER (Parallel x10 + RU check-host v8.7)
# ==================================================

VERSION = "8.7"

TEST_URLS = {
    "google": ("https://www.gstatic.com/generate_204", (204,)),
    "telegram": ("https://web.telegram.org/", (200, 301, 302, 307, 308)),
    "youtube": ("https://www.youtube.com/generate_204", (204,)),
}

# Базовая проверка через туннель: нужен Google (gstatic)
REQUIRED_SITES = ("google",)

IP_SERVICES = (
    "http://ip-api.com/json/?fields=status,message,country,countryCode,query",
    "https://ipwho.is/",
)

TIMEOUT = 10
START_TIMEOUT = 6
RETRIES = 2
RETRY_DELAY = 1
STABILITY_CHECKS = 2

WORKERS = 10
SING_BOX = "sing-box"

# Проверка доступности сервера с российских узлов через check-host.net:
# - Google = ДА, Россия = ДА -> допускается
# - Google = ДА, Россия = НЕТ -> не пропускаем (меньше нерабочей в РФ помойки)
# - Google = НЕТ -> отбрасывается
RU_CHECK_ENABLED = True
STRICT_RU_PASS = True  # True: если Россия говорит НЕТ — не берём; False: пропускать как запас
CHECK_HOST_API = "https://check-host.net"
RU_NODES_LIMIT = 4
RU_MIN_OK = 2
RU_POLL_INTERVAL = 1.0
RU_WAIT_SECONDS = 10.0
RU_MAX_TCP_MS = 1200  # 0 = не ограничивать RU TCP-пинг

_RU_LOCK = threading.Lock()
_RU_CACHE = {}  # "host:port" -> (passed_bool_or_None, ru_ping_ms_or_None)
_RU_NODES = None
_RU_FAILS = 0
_RU_DISABLED = False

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


def parse_vmess(link):
    raw = link[len("vmess://"):].split("#", 1)[0].strip()
    decoded_json = decode_b64(raw)
    if not decoded_json:
        raise ValueError("Invalid VMess base64")
    data = json.loads(decoded_json)

    host = data.get("add")
    uuid = data.get("id")
    if not host or not uuid or not data.get("port"):
        raise ValueError("Invalid VMess configuration")
    port = check_port(data.get("port"))

    network = (data.get("net") or "tcp").lower()
    path = data.get("path") or "/"
    params = {
        "security": [data.get("tls") or ""],
        "sni": [data.get("sni") or data.get("host") or ""],
        "type": [network],
        "path": [path],
        "host": [data.get("host") or ""],
        "fp": [data.get("fp") or ""],
        "alpn": [data.get("alpn") or ""],
        "serviceName": [data.get("path") or ""],
    }

    outbound = {
        "type": "vmess",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "security": data.get("scy") or "auto",
        "alter_id": int(data.get("aid") or 0),
    }
    outbound.update(tls_config(params, host))
    outbound.update(transport_config(params))
    return outbound


def parse_ss(link):
    parsed = urlsplit(link)
    params = parse_qs(parsed.query)
    if first(params, "plugin"):
        raise ValueError("Shadowsocks plugins are not supported")

    if parsed.hostname and parsed.port:
        host = parsed.hostname
        port = check_port(parsed.port)
        username = unquote(parsed.username or "")
        password = unquote(parsed.password or "")
        if not password:
            decoded = decode_b64(username)
            if ":" not in decoded:
                raise ValueError("Unsupported Shadowsocks format")
            method, password = decoded.split(":", 1)
        else:
            method = username
    else:
        raw = link[len("ss://"):].split("#", 1)[0].split("?", 1)[0]
        decoded = decode_b64(raw)
        if "@" not in decoded:
            raise ValueError("Unsupported Shadowsocks format")
        credentials, address = decoded.rsplit("@", 1)
        if ":" not in credentials:
            raise ValueError("Unsupported Shadowsocks format")
        method, password = credentials.split(":", 1)
        address_parsed = urlsplit("//" + address)
        host = address_parsed.hostname
        if not host or not address_parsed.port:
            raise ValueError("Missing server address or port")
        port = check_port(address_parsed.port)

    return {
        "type": "shadowsocks",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "method": method,
        "password": password,
    }


def parse_link(link):
    link = link.strip()
    scheme = link.split("://", 1)[0].lower()

    if scheme == "vmess":
        return parse_vmess(link)
    if scheme == "ss":
        return parse_ss(link)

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

    if scheme == "trojan":
        secret = password or username
        if not secret:
            raise ValueError("Trojan without password")
        tls_params = dict(params)
        if not first(params, "security"):
            tls_params["security"] = ["tls"]
        outbound = {
            "type": "trojan",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "password": secret,
        }
        outbound.update(tls_config(tls_params, host))
        outbound.update(transport_config(params))
        return outbound

    if scheme in ("hysteria2", "hy2"):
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


# ---------- проверка через российские узлы check-host.net ----------

def _get_ru_nodes():
    global _RU_NODES, _RU_FAILS, _RU_DISABLED
    with _RU_LOCK:
        if _RU_DISABLED:
            return []
        if _RU_NODES is not None:
            return _RU_NODES
    try:
        r = requests.get(
            f"{CHECK_HOST_API}/nodes/hosts",
            headers={"Accept": "application/json"},
            timeout=10,
        )
        if r.status_code == 200:
            nodes = (r.json() or {}).get("nodes") or {}
            ru = sorted(n for n in nodes if str(n).lower().startswith("ru"))[:RU_NODES_LIMIT]
            with _RU_LOCK:
                _RU_NODES = ru
                _RU_FAILS = 0
            return ru
    except Exception:
        pass
    with _RU_LOCK:
        _RU_FAILS += 1
        if _RU_FAILS >= 5:
            _RU_DISABLED = True
        _RU_NODES = []
    return []


def check_ru_tcp(host, port):
    """Возвращает (ok_bool_or_None, avg_ru_ping_ms_or_None) через check-host.net."""
    if not RU_CHECK_ENABLED:
        return None, None
    hostport = f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"
    with _RU_LOCK:
        if _RU_DISABLED:
            return None, None
        if hostport in _RU_CACHE:
            return _RU_CACHE[hostport]

    nodes = _get_ru_nodes()
    if not nodes:
        return None, None

    params = [("host", hostport)] + [("node", n) for n in nodes]
    rid = None
    for attempt in range(2):
        try:
            r = requests.get(
                f"{CHECK_HOST_API}/check-tcp",
                params=params,
                headers={"Accept": "application/json"},
                timeout=12,
            )
            if r.status_code == 429:
                time.sleep(2.5 * (attempt + 1))
                continue
            if r.status_code == 200:
                rid = (r.json() or {}).get("request_id")
                if rid:
                    break
        except Exception:
            time.sleep(1.0)

    if not rid:
        with _RU_LOCK:
            global _RU_FAILS, _RU_DISABLED
            _RU_FAILS += 1
            if _RU_FAILS >= 6:
                _RU_DISABLED = True
        return None, None

    deadline = time.time() + RU_WAIT_SECONDS
    time.sleep(1.2)
    last_res = {}
    while time.time() < deadline:
        try:
            rr = requests.get(
                f"{CHECK_HOST_API}/check-result/{rid}",
                headers={"Accept": "application/json"},
                timeout=10,
            )
            if rr.status_code == 200:
                last_res = rr.json() or {}
        except Exception:
            pass

        pings = []
        answered = 0
        for _node, val in last_res.items():
            if val is None:
                continue
            answered += 1
            try:
                item = val[0]
                if isinstance(item, dict) and "time" in item and "error" not in item:
                    pings.append(float(item["time"]) * 1000.0)
            except Exception:
                continue

        if len(pings) >= RU_MIN_OK:
            avg_ms = sum(pings) / len(pings)
            passed = True if not RU_MAX_TCP_MS else (avg_ms <= RU_MAX_TCP_MS)
            with _RU_LOCK:
                _RU_FAILS = 0
                _RU_CACHE[hostport] = (passed, round(avg_ms, 1))
            return passed, round(avg_ms, 1)

        pending = max(0, len(nodes) - answered)
        if answered > 0 and len(pings) + pending < RU_MIN_OK:
            with _RU_LOCK:
                _RU_FAILS = 0
                _RU_CACHE[hostport] = (False, None)
            return False, None

        if pending == 0 and answered > 0:
            passed = len(pings) >= min(RU_MIN_OK, answered)
            avg_ms = (sum(pings) / len(pings)) if pings else None
            if passed and RU_MAX_TCP_MS and avg_ms is not None and avg_ms > RU_MAX_TCP_MS:
                passed = False
            with _RU_LOCK:
                _RU_FAILS = 0
                _RU_CACHE[hostport] = (passed, round(avg_ms, 1) if avg_ms is not None else None)
            return passed, (round(avg_ms, 1) if avg_ms is not None else None)

        time.sleep(RU_POLL_INTERVAL)

    with _RU_LOCK:
        _RU_CACHE[hostport] = (None, None)
    return None, None


# ---------- sing-box и проверки ----------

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
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def stop_process(process):
    if not process or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3)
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
    if link.lower().startswith("vmess://"):
        try:
            raw = link[len("vmess://"):].split("#", 1)[0]
            data = json.loads(decode_b64(raw))
            data["ps"] = name
            encoded = base64.b64encode(json.dumps(data, ensure_ascii=False).encode("utf-8")).decode("ascii")
            return "vmess://" + encoded
        except Exception:
            pass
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
        if attempt + 1 < attempts:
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
        "ru_ok": None,
        "ru_ping": None,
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

                if ok:
                    for _ in range(STABILITY_CHECKS):
                        time.sleep(1)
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
                google_ok = all(sites.get(name) for name in REQUIRED_SITES)

                ru_ok = None
                ru_ping = None
                if google_ok and RU_CHECK_ENABLED and outbound["type"] != "hysteria2":
                    ru_ok, ru_ping = check_ru_tcp(outbound["server"], outbound["server_port"])
                results["ru_ok"] = ru_ok
                results["ru_ping"] = ru_ping

                if not google_ok:
                    results["working"] = False
                    results["error"] = "Google check failed"
                elif STRICT_RU_PASS and ru_ok is False:
                    results["working"] = False
                    results["error"] = "Unreachable from RU nodes (check-host)"
                else:
                    results["working"] = True

                if results["working"]:
                    results.update(check_ip(proxy))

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
    """Проверяет список ссылок параллельно в max_workers потоков (по умолчанию 10)."""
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
