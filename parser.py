import base64
import hashlib
import html
import json
import os
import re
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote, urljoin, quote

import requests
import urllib3
from checker import check_link

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ROOT = Path(__file__).resolve().parent

SOURCES_FILE = ROOT / "sources.txt"
DATABASE_FILE = ROOT / "servers.json"
SUBSCRIPTION_FILE = ROOT / "subscription.txt"
RESULTS_DIR = ROOT / "results"
STATS_FILE = ROOT / "stats.json"

MAX_SERVERS = 50
SERVER_TTL_HOURS = 24  # сервер, которого уже сутки нет ни в одном источнике, удаляется
# Оформление подписки в клиенте (читается из первых строк subscription.txt)
PROFILE_TITLE = "Flogger VPN"
PROFILE_ANNOUNCE = "✨ Наш ТГ канал: https://t.me/Flogger_VPN | 🆓 Бесплатная подписка ЧС | ✅ Без Ограничений!"
PROFILE_UPDATE_INTERVAL = 1  # как часто клиент сам обновляет подписку, в часах

SERVER_MAX_AGE_HOURS = 48  # сервер старше этого возраста считается старым и идёт в подписку в последнюю очередь
MIN_SERVERS = 10  # если свежих меньше, подписку добирают старыми, чтобы она не опустела
HISTORY_DAYS = 30  # сколько дней помнить, когда сервер впервые появился
MAX_PING = 1500  # мс; более медленные серверы не попадают в подписку
VERSION = "8.8"

ALLOWED = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "hysteria2://",
    "hy2://",
)

PROTOCOLS = (
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria2",
)

HWID_SPOOF = True
HWID_SEED = os.environ.get("HWID_SEED", "FloggerVPN")
HWID_FIXED = os.environ.get("SUB_HWID", "")
HWID_OS = "Android"
HWID_OS_VER = "14"
HWID_MODEL = "Happ Client"

FETCH_RETRIES = 3
FETCH_HEADERS_LIST = [
    {
        "User-Agent": "v2rayN/6.42",
        "Accept": "text/plain, application/octet-stream, */*",
        "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
    },
    {
        "User-Agent": "Happ/7.0.0",
        "Accept": "text/plain, application/octet-stream, */*",
        "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
    },
    {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
    },
]

GITHUB_RAW_HOSTS = (
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
)

LINK_PATTERN = re.compile(r'(?i)(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s<>"\'\]\[{}\\]+')
ENCODED_LINK_PATTERN = re.compile(r'(?i)(?:vless|vmess|trojan|ss|hysteria2|hy2)%3A%2F%2F[^\s<>"\'\]\[{}\\&]+')
BASE64_PATTERN = re.compile(r'(?<![A-Za-z0-9+/=_-])[A-Za-z0-9_+/=-]{20,}')


def now():
    return datetime.now(timezone.utc)


def iso(value=None):
    return (value or now()).isoformat()


def parse_date(value):
    if not value:
        return datetime.min.replace(tzinfo=timezone.utc)
    try:
        result = datetime.fromisoformat(value)
        if result.tzinfo is None:
            result = result.replace(tzinfo=timezone.utc)
        return result
    except (TypeError, ValueError):
        return datetime.min.replace(tzinfo=timezone.utc)


def atomic_write(path, content):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    os.replace(temporary, path)


def save_json(path, data):
    atomic_write(path, json.dumps(data, ensure_ascii=False, indent=2))


def make_hwid():
    if HWID_FIXED.strip():
        return HWID_FIXED.strip()
    return hashlib.sha256(HWID_SEED.encode("utf-8")).hexdigest()[:16]


HWID = make_hwid()


def hwid_headers():
    if not HWID_SPOOF:
        return {}
    return {
        "x-hwid": HWID,
        "x-device-os": HWID_OS,
        "x-ver-os": HWID_OS_VER,
        "x-device-model": HWID_MODEL,
    }


def build_fetch_headers(attempt=0):
    headers = dict(FETCH_HEADERS_LIST[attempt % len(FETCH_HEADERS_LIST)])
    headers.update(hwid_headers())
    return headers


def parse_source_line(raw_line):
    """Очищает строку из sources.txt от кавычек, запятых и комментариев."""
    line = (raw_line or "").strip()
    if not line or line.startswith("#"):
        return ""
    if not line.startswith(("http://", "https://")):
        line = line.lstrip("\"'`").rstrip("\"'`,; \t")
        if not line or line.startswith("#"):
            return ""
        return line

    # Если после URL через пробел идёт комментарий/метка (например: "https://...", #tag) — отрезаем
    match = re.match(r'^(https?://[^\s"\'`,;]+)', line)
    if match:
        url = match.group(1).rstrip("\"'`,;)")
    else:
        url = line.split("#", 1)[0].strip().strip("\"'`,;)")

    if not url:
        return ""
    # Оставляем пробелы внутри пути только если они явно были в самом URL и не оканчиваются кавычкой
    url = url.replace(" ", "%20")
    return url


def load_sources_file(path):
    sources = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        cleaned = parse_source_line(raw_line)
        if cleaned and cleaned not in sources:
            sources.append(cleaned)
    return sources


def decode_base64(value):
    value = (value or "").strip()
    if not value:
        return ""
    value_padded = value + "=" * (-len(value) % 4)
    for altchars in (b"-_", b"+/"):
        try:
            decoded = base64.b64decode(value_padded, altchars=altchars, validate=False)
            res = decoded.decode("utf-8", errors="ignore")
            if "://" in res or "outbounds" in res or '"protocol"' in res or '"type"' in res:
                return res
        except Exception:
            continue
    return ""


def extract_real_target_url(source):
    parsed = urlsplit(source)
    query_params = parse_qs(parsed.query)

    for key in ("url", "sub", "link", "target", "file", "data"):
        if key in query_params:
            inner_url = unquote(query_params[key][0]).strip().strip("\"'`,;)")
            if inner_url.startswith(("http://", "https://")):
                return inner_url.replace(" ", "%20")
    return source


def is_github_raw_url(url):
    host = (urlsplit(url).hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in GITHUB_RAW_HOSTS)


def download(url, as_client=True):
    session = requests.Session()
    session.trust_env = False
    try:
        for attempt in range(FETCH_RETRIES):
            verify = False if attempt == FETCH_RETRIES - 1 else True
            headers = build_fetch_headers(attempt) if as_client else FETCH_HEADERS_LIST[-1]
            try:
                r = session.get(
                    url,
                    headers=headers,
                    timeout=25,
                    allow_redirects=True,
                    verify=verify,
                )
            except requests.exceptions.SSLError:
                if verify:
                    continue
                print(f"[SKIP] SSL error for {url}")
                return ""
            except Exception as e:
                print(f"[SKIP] Failed to fetch {url}: {e}")
                return ""

            if r.status_code in (429, 500, 502, 503, 504) and attempt < FETCH_RETRIES - 1:
                time.sleep(1.5 * (attempt + 1))
                continue
            if r.status_code != 200:
                print(f"[SKIP] HTTP {r.status_code} for {url}")
                return ""

            text = r.content.decode("utf-8", errors="ignore").strip()
            if text or attempt == FETCH_RETRIES - 1:
                return text
            time.sleep(1.0)
    finally:
        session.close()
    return ""


def alternative_urls(url):
    """Запасные адреса для того же файла. Codeberg часто закрывает обычный raw
    (403), но отдаёт тот же файл через свой API."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    match = re.match(r"^/([^/]+)/([^/]+)/raw/(?:branch|tag|commit)/([^/]+)/(.+)$", parsed.path)
    if host in ("codeberg.org", "www.codeberg.org") and match:
        owner, repo, ref, path = match.groups()
        return [f"https://codeberg.org/api/v1/repos/{owner}/{repo}/raw/{path}?ref={ref}"]
    return []


def has_configs(text):
    if not text:
        return False
    if extract_links(text) or json_to_links(text):
        return True
    decoded = decode_base64(text)
    if decoded and (extract_links(decoded) or json_to_links(decoded)):
        return True
    return False


def fetch_url(raw_url):
    cleaned = parse_source_line(raw_url)
    if not cleaned:
        return ""
    inner = extract_real_target_url(cleaned)

    targets = [cleaned]
    if inner != cleaned:
        targets.append(inner)

    candidates = []
    for target in targets:
        if is_github_raw_url(target):
            if target.startswith("http://"):
                candidates.append(("https://" + target[len("http://"):], True))
            candidates.append((target, True))
            continue

        candidates.append((target, True))
        if target.startswith("http://"):
            candidates.append(("https://" + target[len("http://"):], True))
        elif target.startswith("https://"):
            candidates.append(("http://" + target[len("https://"):], True))
        for alt in alternative_urls(target):
            candidates.append((alt, True))

    last_text = ""
    seen = set()
    for url, as_client in candidates:
        key = (url, as_client)
        if key in seen:
            continue
        seen.add(key)

        text = download(url, as_client=as_client)
        if not text:
            continue
        if has_configs(text):
            return text
        decoded = decode_base64(text)
        if decoded and has_configs(decoded):
            return decoded
        last_text = last_text or text
    return last_text


# ============================================================
# JSON-КОНФИГИ (xray / sing-box) -> ССЫЛКИ
# ============================================================

def _first_of(v):
    if isinstance(v, (list, tuple)):
        return v[0] if v else None
    return v


def _listify(v):
    if isinstance(v, (list, tuple)):
        return ",".join(str(x) for x in v if x)
    return v


def _hostport_str(h):
    h = str(h).strip()
    return f"[{h}]" if ":" in h and not h.startswith("[") else h


def _qs(params):
    return "&".join(
        f"{k}={quote(str(v), safe='')}"
        for k, v in params.items()
        if v is not None and v != ""
    )


def _frag(remark):
    return f"#{quote(str(remark))}" if remark else ""


def _vmess_link(host, port, uid, aid, scy, p, remark):
    if p.get("security") == "reality":
        return None
    net = p.get("type") or "tcp"
    obj = {
        "v": "2",
        "ps": remark or "",
        "add": host,
        "port": str(port),
        "id": uid,
        "aid": str(aid or 0),
        "scy": scy or "auto",
        "net": net,
        "type": "none",
        "host": p.get("host") or "",
        "path": (p.get("serviceName") if net == "grpc" else p.get("path")) or "",
        "tls": "tls" if p.get("security") == "tls" else "",
        "sni": p.get("sni") or "",
        "alpn": p.get("alpn") or "",
        "fp": p.get("fp") or "",
    }
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return "vmess://" + base64.b64encode(raw).decode("ascii")


def _ss_link(host, port, method, password, remark):
    if not (host and port and method and password):
        return None
    cred = base64.urlsafe_b64encode(f"{method}:{password}".encode("utf-8")).decode("ascii").rstrip("=")
    return f"ss://{cred}@{_hostport_str(host)}:{port}{_frag(remark)}"


def _xray_stream_params(ss):
    ss = ss or {}
    if (ss.get("sockopt") or {}).get("dialerProxy"):
        return None
    net = str(ss.get("network") or "tcp").lower()
    sec = str(ss.get("security") or "none").lower()
    if net in ("raw", ""):
        net = "tcp"
    p = {"type": net, "security": sec}

    if net == "ws":
        s = ss.get("wsSettings") or {}
        h = s.get("headers") or {}
        p["path"] = s.get("path") or "/"
        p["host"] = s.get("host") or h.get("Host") or h.get("host")
    elif net == "grpc":
        p["serviceName"] = (ss.get("grpcSettings") or {}).get("serviceName")
    elif net in ("xhttp", "splithttp"):
        s = ss.get("xhttpSettings") or ss.get("splithttpSettings") or {}
        p["type"] = "xhttp"
        p["path"] = s.get("path") or "/"
        p["host"] = s.get("host")
        p["mode"] = s.get("mode")
        if s.get("extra"):
            p["extra"] = json.dumps(s["extra"], ensure_ascii=False, separators=(",", ":"))
    elif net == "httpupgrade":
        s = ss.get("httpupgradeSettings") or {}
        p["path"] = s.get("path") or "/"
        p["host"] = s.get("host")
    elif net in ("h2", "http"):
        s = ss.get("httpSettings") or {}
        p["type"] = "h2"
        p["path"] = s.get("path") or "/"
        p["host"] = _first_of(s.get("host"))
    elif net == "tcp":
        hdr = (((ss.get("tcpSettings") or ss.get("rawSettings") or {}).get("header")) or {}).get("type")
        if hdr and str(hdr).lower() != "none":
            return None
    else:
        return None

    if sec == "tls":
        t = ss.get("tlsSettings") or {}
        p["sni"] = t.get("serverName")
        p["fp"] = t.get("fingerprint")
        p["alpn"] = _listify(t.get("alpn"))
        if t.get("allowInsecure"):
            p["allowInsecure"] = 1
    elif sec == "reality":
        r = ss.get("realitySettings") or {}
        p["sni"] = r.get("serverName")
        p["fp"] = r.get("fingerprint")
        p["pbk"] = r.get("publicKey") or r.get("password")
        p["sid"] = r.get("shortId")
        p["spx"] = r.get("spiderX")
    elif sec != "none":
        return None
    return p


def _xray_ob_to_link(ob, remark):
    proto = str(ob.get("protocol") or "").lower()
    if proto not in ("vless", "vmess", "trojan", "shadowsocks", "hysteria") or ob.get("proxySettings"):
        return None
    st = ob.get("settings") or {}
    ss = ob.get("streamSettings")

    if proto in ("vless", "vmess"):
        vn = _first_of(st.get("vnext")) or st
        host, port = vn.get("address"), vn.get("port")
        user = _first_of(vn.get("users")) or vn
        uid = user.get("id")
        p = _xray_stream_params(ss)
        if p is None or not (host and port and uid):
            return None
        if proto == "vmess":
            return _vmess_link(host, port, uid, user.get("alterId"), user.get("security"), p, remark)
        q = {"encryption": user.get("encryption") or "none", "flow": user.get("flow"), **p}
        return f"vless://{uid}@{_hostport_str(host)}:{port}?{_qs(q)}{_frag(remark)}"

    if proto == "trojan":
        sv = _first_of(st.get("servers")) or st
        host, port, pw = sv.get("address"), sv.get("port"), sv.get("password")
        p = _xray_stream_params(ss)
        if p is None or not (host and port and pw):
            return None
        return f"trojan://{quote(str(pw), safe='')}@{_hostport_str(host)}:{port}?{_qs(p)}{_frag(remark)}"

    if proto == "shadowsocks":
        sv = _first_of(st.get("servers")) or st
        return _ss_link(sv.get("address"), sv.get("port"), sv.get("method"), sv.get("password"), remark)

    host, port = st.get("address"), st.get("port")
    hs = (ss or {}).get("hysteriaSettings") or {}
    auth = hs.get("auth")
    if str(hs.get("version", st.get("version", 2))) != "2" or not (host and port and auth):
        return None
    t = (ss or {}).get("tlsSettings") or {}
    q = {
        "sni": t.get("serverName"),
        "alpn": _listify(t.get("alpn")),
        "insecure": 1 if t.get("allowInsecure") else None,
    }
    return f"hy2://{quote(str(auth), safe='')}@{_hostport_str(host)}:{port}?{_qs(q)}{_frag(remark)}"


def _singbox_params(ob):
    tls = ob.get("tls") or {}
    tr = ob.get("transport") or {}
    net = str(tr.get("type") or "tcp").lower()
    p = {"type": net, "security": "none"}
    if net == "ws":
        h = tr.get("headers") or {}
        p["path"] = tr.get("path") or "/"
        p["host"] = _first_of(h.get("Host") or h.get("host"))
    elif net == "grpc":
        p["serviceName"] = tr.get("service_name")
    elif net == "httpupgrade":
        p["path"] = tr.get("path") or "/"
        p["host"] = _first_of(tr.get("host"))
    elif net == "http":
        p["type"] = "h2"
        p["path"] = _first_of(tr.get("path")) or "/"
        p["host"] = _first_of(tr.get("host"))
    elif net != "tcp":
        return None
    if tls.get("enabled"):
        rl = tls.get("reality") or {}
        p["security"] = "reality" if rl.get("enabled") else "tls"
        p["sni"] = tls.get("server_name")
        p["fp"] = (tls.get("utls") or {}).get("fingerprint")
        p["alpn"] = _listify(tls.get("alpn"))
        if tls.get("insecure"):
            p["allowInsecure"] = 1
        if rl.get("enabled"):
            p["pbk"] = rl.get("public_key")
            p["sid"] = rl.get("short_id")
    return p


def _singbox_ob_to_link(ob, remark):
    t = str(ob.get("type") or "").lower()
    if t not in ("vless", "vmess", "trojan", "shadowsocks", "hysteria2") or ob.get("detour"):
        return None
    host, port = ob.get("server"), ob.get("server_port")
    ports = ob.get("server_ports")

    if t == "hysteria2":
        pw = ob.get("password")
        if not port and ports:
            port = str(_first_of(ports)).replace("-", ":").split(":")[0]
        if not (host and port and pw):
            return None
        tls = ob.get("tls") or {}
        q = {
            "sni": tls.get("server_name"),
            "alpn": _listify(tls.get("alpn")),
            "insecure": 1 if tls.get("insecure") else None,
        }
        obfs = ob.get("obfs") or {}
        if str(obfs.get("type") or "").lower() == "salamander" and obfs.get("password"):
            q["obfs"] = "salamander"
            q["obfs-password"] = obfs.get("password")
        if ports:
            q["mport"] = ",".join(str(x).replace(":", "-") for x in ports)
        return f"hy2://{quote(str(pw), safe='')}@{_hostport_str(host)}:{port}?{_qs(q)}{_frag(remark)}"

    if not (host and port):
        return None
    if t == "shadowsocks":
        if ob.get("plugin"):
            return None
        return _ss_link(host, port, ob.get("method"), ob.get("password"), remark)

    p = _singbox_params(ob)
    if p is None:
        return None
    if t == "vless":
        uid = ob.get("uuid")
        if not uid:
            return None
        q = {"encryption": "none", "flow": ob.get("flow"), **p}
        return f"vless://{uid}@{_hostport_str(host)}:{port}?{_qs(q)}{_frag(remark)}"
    if t == "vmess":
        uid = ob.get("uuid")
        if not uid:
            return None
        return _vmess_link(host, port, uid, ob.get("alter_id"), ob.get("security"), p, remark)
    pw = ob.get("password")
    if not pw:
        return None
    return f"trojan://{quote(str(pw), safe='')}@{_hostport_str(host)}:{port}?{_qs(p)}{_frag(remark)}"


def _json_values(raw):
    texts = [raw or ""]
    if raw and not raw.lstrip().startswith(("{", "[")):
        dec = decode_base64(raw)
        if dec and dec.lstrip().startswith(("{", "[")):
            texts.append(dec)
    out = []
    for text in texts:
        t = text.strip()
        if not t:
            continue
        try:
            out.append(json.loads(t))
            continue
        except Exception:
            pass
        for line in t.splitlines():
            line = line.strip()
            if line[:1] in ("{", "["):
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
    return out


def json_to_links(raw):
    links = set()
    for val in _json_values(raw):
        for obj in (val if isinstance(val, list) else [val]):
            if isinstance(obj, str) and is_allowed(obj.strip()):
                links.add(obj.strip())
                continue
            if not isinstance(obj, dict):
                continue
            remark = obj.get("remarks") or obj.get("remark") or obj.get("ps") or obj.get("name") or ""
            outs = obj.get("outbounds")
            if not isinstance(outs, list):
                outs = [obj] if (obj.get("protocol") or obj.get("type")) else []
            for ob in outs:
                if not isinstance(ob, dict):
                    continue
                try:
                    if "protocol" in ob:
                        link = _xray_ob_to_link(ob, remark)
                    elif "type" in ob:
                        link = _singbox_ob_to_link(ob, remark)
                    else:
                        link = None
                except Exception:
                    link = None
                if link and is_allowed(link):
                    links.add(link)
    return links


# ============================================================
# TELEGRAM И ОБЫЧНЫЕ ИСТОЧНИКИ
# ============================================================

TELEGRAM_HOSTS = ("t.me", "telegram.me", "telegram.dog")


def telegram_channel(source):
    parsed = urlsplit(source)
    if (parsed.hostname or "").lower() not in TELEGRAM_HOSTS:
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if not parts:
        return None
    if parts[0] == "s" and len(parts) > 1:
        return parts[1]
    return parts[0]


def report_telegram_page(content):
    posts = content.count('data-post="')
    raw = len(re.findall(r"(?i)(?:vless|vmess|trojan|ss|hysteria2|hy2)://", content))
    print(f"[TG] Page: {len(content)} chars | posts: {posts} | raw links in text: {raw}")
    if posts == 0:
        text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", content)).strip()
        print(f"[TG] WARNING: no posts on page (preview disabled or blocked). Text: {text[:200]}")


TELEGRAM_PAGES = 2


def fetch_telegram_channel(channel):
    pages = []
    before = None
    for _ in range(TELEGRAM_PAGES):
        text = ""
        for host in ("t.me", "telegram.me"):
            url = f"https://{host}/s/{channel}"
            if before:
                url += f"?before={before}"
            text = fetch_url(url)
            if "tgme_widget_message" in text:
                break
        if "tgme_widget_message" not in text:
            if not pages:
                return text
            break
        pages.append(text)
        ids = [int(i) for i in re.findall(r'data-post="[^/"]+/(\d+)"', text)]
        if not ids or min(ids) <= 1:
            break
        before = min(ids)
    return "\n".join(pages)


def get_source_content(source):
    cleaned = parse_source_line(source)
    if not cleaned:
        return ""
    if cleaned.startswith(("http://", "https://")):
        try:
            channel = telegram_channel(cleaned)
            if channel:
                return fetch_telegram_channel(channel)
            return fetch_url(cleaned)
        except Exception as error:
            print(f"[SOURCE ERROR] {cleaned}: {error}")
            return ""
    return cleaned


FOLLOW_LIMIT = 10
FOLLOW_EXTENSIONS = (".txt", ".list", ".conf", ".yaml", ".yml", ".json", ".sub")
FOLLOW_SKIP_HOSTS = (
    "t.me", "telegram.me", "telegram.org", "github.com", "youtube.com", "youtu.be",
    "google.com", "facebook.com", "twitter.com", "x.com", "instagram.com", "vk.com",
    "play.google.com", "apps.apple.com",
)


def find_followable(content, base_url):
    text = html.unescape(content)
    found = []
    for attr, bare in re.findall(r'(?:href|src)=["\']([^"\'#]+)["\']|(https?://[^\s"\'<>]+)', text):
        url = parse_source_line(urljoin(base_url, (attr or bare).strip()))
        if not url:
            continue
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        path = parsed.path.lower()
        if parsed.scheme not in ("http", "https") or not host:
            continue
        if any(host == s or host.endswith("." + s) for s in FOLLOW_SKIP_HOSTS):
            continue
        if path.endswith(FOLLOW_EXTENSIONS) or "/sub" in path or "subscri" in path or "/raw/" in path:
            if url not in found:
                found.append(url)
    return found[:FOLLOW_LIMIT]


def follow_links(content, base_url):
    links = set()
    for url in find_followable(content, base_url):
        inner = fetch_url(url)
        got = extract_links(inner) if inner else set()
        print(f"[FOLLOW] {url} -> {len(got)} configurations")
        links.update(got)
    return links


def is_allowed(link):
    low = link.lower()
    if not low.startswith(ALLOWED):
        return False
    if "@127.0.0.1" in low or "@localhost" in low or "00000000-0000-0000-0000-000000000000" in low:
        return False
    return True


def extract_links(content):
    found = set()

    def add_matches(text):
        text = html.unescape(text).replace("\\/", "/")
        for match in LINK_PATTERN.findall(text):
            link = match.rstrip(".,;!)")
            if is_allowed(link):
                found.add(link)
        for match in ENCODED_LINK_PATTERN.findall(text):
            link = unquote(match).rstrip(".,;!)")
            if is_allowed(link):
                found.add(link)
        found.update(json_to_links(text))

    add_matches(content)
    for candidate in BASE64_PATTERN.findall(content):
        decoded = decode_base64(candidate)
        if decoded:
            add_matches(decoded)
    return found


def protocol_of(link):
    scheme = link.split("://", 1)[0].lower()
    if scheme == "hy2":
        return "hysteria2"
    if scheme == "ss":
        return "shadowsocks"
    return scheme


def config_id(link):
    return hashlib.sha256(link.split("#", 1)[0].strip().encode("utf-8")).hexdigest()


def empty_database():
    return {"version": VERSION, "updated": None, "servers": [], "channels": {}, "history": {}}


def load_database():
    if not DATABASE_FILE.exists():
        return empty_database()
    try:
        data = json.loads(DATABASE_FILE.read_text(encoding="utf-8"))
        data.setdefault("servers", [])
        data.setdefault("channels", {})
        data.setdefault("history", {})
        data["version"] = VERSION
        return data
    except Exception:
        return empty_database()


def save_database(database):
    database["version"] = VERSION
    database["updated"] = iso()
    save_json(DATABASE_FILE, database)


def collect_sources(sources, database):
    discovered = {}
    source_errors = 0
    channels_state = database.setdefault("channels", {})

    for raw_source in sources:
        source = parse_source_line(raw_source)
        if not source:
            continue
        print(f"\n[FETCH] {source}")
        content = get_source_content(source)
        if not content:
            source_errors += 1
            continue

        channel_slug = telegram_channel(source)
        if channel_slug:
            stored_last_id = channels_state.get(channel_slug, {}).get("last_message_id", 0)
            links = extract_links(content)
            post_ids = [int(i) for i in re.findall(r'data-post="[^/"]+/(\d+)"', content)]
            channels_state[channel_slug] = {
                "last_message_id": max([stored_last_id] + post_ids),
                "last_checked": iso(),
            }
            print(f"[TG] Channel: {channel_slug} | Found links: {len(links)}")
            report_telegram_page(content)
        else:
            links = extract_links(content)
            if not links and source.startswith(("http://", "https://")) and not is_github_raw_url(source):
                links = follow_links(content, source)
            print(f"[FOUND] {len(links)} configurations")
            if not links:
                snippet = re.sub(r"\s+", " ", content)[:200]
                print(f"[DEBUG] {len(content)} chars, no links. Starts with: {snippet}")

        for link in links:
            discovered[config_id(link)] = link

    return discovered, source_errors


def update_discovered(servers, discovered, history):
    existing = {item["id"]: item for item in servers if item.get("id")}
    new_count = 0
    stamp = iso()

    for item in servers:
        if item.get("id"):
            history.setdefault(item["id"], {
                "first": item.get("first_seen") or stamp,
                "last": item.get("last_seen") or stamp,
            })

    for identifier, link in discovered.items():
        record = history.setdefault(identifier, {"first": stamp, "last": stamp})
        record["last"] = stamp

        if identifier in existing:
            item = existing[identifier]
            item["last_seen"] = stamp
            item["first_seen"] = record["first"]
            if link != item.get("link"):
                item["link"] = link
        else:
            item = {
                "id": identifier,
                "protocol": protocol_of(link),
                "link": link,
                "first_seen": record["first"],
                "last_seen": stamp,
                "last_checked": None,
                "last_success": None,
                "failures": 0,
                "status": "untested",
                "ip": None,
                "country": None,
                "country_code": None,
            }
            servers.append(item)
            existing[identifier] = item
            new_count += 1
    return new_count


def prune_history(history):
    cutoff = now() - timedelta(days=HISTORY_DAYS)
    for identifier in [i for i, rec in history.items() if parse_date(rec.get("last")) < cutoff]:
        del history[identifier]


def is_fresh(item):
    cutoff = now() - timedelta(hours=SERVER_MAX_AGE_HOURS)
    return parse_date(item.get("first_seen")) >= cutoff


def apply_check_result(item, result):
    item["last_checked"] = iso()
    item["google"] = bool(result.get("google"))
    item["telegram"] = bool(result.get("telegram"))

    if result.get("ip"):
        item["ip"] = result["ip"]
    if result.get("country"):
        item["country"] = result["country"]
    if result.get("country_code"):
        item["country_code"] = result["country_code"]
    if result.get("server_name"):
        item["server_name"] = result["server_name"]
        if result.get("link"):
            item["link"] = result["link"]

    if result.get("working"):
        item["status"] = "working"
        item["last_success"] = iso()
        item["ping"] = result.get("ping")
        item["failures"] = 0
        return "working"

    item["status"] = "dead"
    item["failures"] = item.get("failures", 0) + 1
    return "dead"


def check_servers(servers):
    checked = 0
    working = []
    removed_dead = 0

    for index, item in enumerate(servers, start=1):
        link = item.get("link", "")
        if not link:
            continue

        checked += 1
        print(f"\n[CHECK {index}/{len(servers)}] {item.get('protocol', 'unknown')}")

        try:
            result = check_link(link)
        except Exception as error:
            result = {"working": False, "error": str(error)[:250]}

        status = apply_check_result(item, result)

        if status == "working":
            working.append(item)
            print(f"[WORKING] Ping={result.get('ping')}ms | {item.get('server_name')}")
        else:
            print("[DEAD] Removing.")
            removed_dead += 1

    return working, checked, removed_dead


def cleanup_servers(servers):
    cleaned = []
    expired = 0
    cutoff_12h = now() - timedelta(hours=12)
    cutoff_seen = now() - timedelta(hours=SERVER_TTL_HOURS)

    for item in servers:
        status = item.get("status")
        last_success = parse_date(item.get("last_success"))
        last_seen = parse_date(item.get("last_seen") or item.get("last_success"))

        if status != "working" or last_success < cutoff_12h or last_seen < cutoff_seen:
            expired += 1
            continue
        cleaned.append(item)

    print(f"[CLEANUP] Removed dead/old: {expired}. Kept working: {len(cleaned)}")
    return cleaned, expired


def b64_header(text):
    return "base64:" + base64.b64encode(text.encode("utf-8")).decode("ascii")


def subscription_header():
    return "\n".join([
        f"#profile-title: {b64_header(PROFILE_TITLE)}",
        f"#profile-update-interval: {PROFILE_UPDATE_INTERVAL}",
        f"#announce: {b64_header(PROFILE_ANNOUNCE)}",
    ])


def write_results(exportable):
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    groups = {protocol: [] for protocol in PROTOCOLS}
    for item in exportable:
        protocol = item.get("protocol")
        link = item.get("link")
        if protocol in groups and link:
            groups[protocol].append(link)

    for protocol, links in groups.items():
        atomic_write(RESULTS_DIR / f"{protocol}.txt", "\n".join(links))

    keep = {f"{protocol}.txt" for protocol in PROTOCOLS}
    for stale in RESULTS_DIR.glob("*.txt"):
        if stale.name not in keep:
            stale.unlink()
            print(f"[CLEANUP] Removed stale file: {stale.name}")

    links_text = "\n".join(item["link"] for item in exportable if item.get("link"))
    atomic_write(SUBSCRIPTION_FILE, subscription_header() + "\n" + links_text)


def main():
    started = time.time()
    print("=" * 55)
    print(f"       FLOGGER VPN PARSER {VERSION}")
    print("=" * 55)

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    if not SOURCES_FILE.exists():
        raise FileNotFoundError("sources.txt not found")

    sources = load_sources_file(SOURCES_FILE)

    database = load_database()
    servers = database["servers"]
    history = database["history"]

    servers, expired = cleanup_servers(servers)
    discovered, source_errors = collect_sources(sources, database)
    new_count = update_discovered(servers, discovered, history)
    prune_history(history)

    print(f"\n[INFO] Checking {len(servers)} current configurations...")
    working_servers, checked, removed_dead = check_servers(servers)

    unique_working = {}
    for item in working_servers:
        if item.get("id") and item["id"] not in unique_working:
            unique_working[item["id"]] = item

    filtered_working = [
        x for x in unique_working.values() if (x.get("ping") or 99999) <= MAX_PING
    ]
    filtered_working.sort(key=lambda x: x.get("ping") or 99999)

    fresh = [x for x in filtered_working if is_fresh(x)]
    old = [x for x in filtered_working if not is_fresh(x)]

    fresh_taken = fresh[:MAX_SERVERS]
    exportable = list(fresh_taken)
    old_taken = []
    if len(exportable) < MIN_SERVERS:
        old_taken = old[: MIN_SERVERS - len(exportable)]
        exportable += old_taken
        print(f"[OLD] Fresh servers: {len(fresh)}. Added {len(old_taken)} old to reach minimum {MIN_SERVERS}.")

    old_skipped = max(0, len(old) - len(old_taken))
    print(f"[INFO] Working: {len(filtered_working)} | fresh: {len(fresh)} | old skipped: {old_skipped}")
    exportable.sort(key=lambda x: x.get("ping") or 99999)

    database["servers"] = exportable
    save_database(database)
    write_results(exportable)

    stats = {
        "version": VERSION,
        "updated": iso(),
        "sources": len(sources),
        "source_errors": source_errors,
        "found": len(discovered),
        "new": new_count,
        "expired": expired,
        "checked": checked,
        "working": len(filtered_working),
        "fresh": len(fresh),
        "old": len(old),
        "subscription": len(exportable),
        "removed_dead": removed_dead,
        "duration_seconds": round(time.time() - started, 2),
    }
    save_json(STATS_FILE, stats)
    print("\n[OK] Parser finished successfully.")


if __name__ == "__main__":
    main()
