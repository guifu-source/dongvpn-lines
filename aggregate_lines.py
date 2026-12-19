import base64
import collections
import concurrent.futures
import copy
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qs, quote, unquote, urlencode

BASE = os.path.dirname(os.path.abspath(__file__))
TCP_TARGET = 150
UDP_TARGET = 30
# 122: TCP+bare-TLS only proves the entrance is open (Reality
# fallback / CF anycast fake-alive, dead credentials, truncated
# ws path all pass). Oversample candidates, then keep only nodes
# whose real sing-box handshake (Clash API delay through the exact
# outbound) returns delay > 0. Final cut happens after that.
TCP_CANDIDATES = 450
UDP_CANDIDATES = 90
HANDSHAKE_TIMEOUT_MS = 5000
HANDSHAKE_URL = "https://1.1.1.1/cdn-cgi/trace"
HANDSHAKE_WORKERS = 32
HANDSHAKE_CHUNK = 60
MIN_VERIFIED_TCP = 30
UDP_TYPES = {"hysteria2", "hysteria", "tuic"}
ALLOWED_TYPES = UDP_TYPES | {"shadowsocks", "vless", "vmess", "trojan", "anytls"}
SS_METHODS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-poly1305", "chacha20-ietf-poly1305",
    "xchacha20-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}
REGION_RULES = [
    ("日本", ["日本", "东京", "大阪", "🇯🇵", "japan", "tokyo", "osaka"]),
    ("新加坡", ["新加坡", "🇸🇬", "singapore"]),
    ("香港", ["香港", "🇭🇰", "hong kong", "hongkong"]),
    ("台湾", ["台湾", "台北", "🇹🇼", "taiwan", "taipei"]),
    ("韩国", ["韩国", "首尔", "🇰🇷", "korea", "seoul"]),
    ("德国", ["德国", "法兰克福", "🇩🇪", "germany", "frankfurt"]),
    ("美国", ["美国", "洛杉矶", "纽约", "芝加哥", "西雅图", "圣何塞", "达拉斯", "🇺🇸",
              "united states", "los angeles", "new york", "chicago", "seattle", "san jose", "dallas"]),
    ("荷兰", ["荷兰", "阿姆斯特丹", "🇳🇱", "netherlands", "amsterdam"]),
    ("英国", ["英国", "伦敦", "🇬🇧", "united kingdom", "london", "england"]),
    ("法国", ["法国", "巴黎", "🇫🇷", "france", "paris"]),
    ("加拿大", ["加拿大", "多伦多", "温哥华", "🇨🇦", "canada", "toronto", "vancouver"]),
    ("澳大利亚", ["澳大利亚", "澳洲", "悉尼", "🇦🇺", "australia", "sydney"]),
    ("俄罗斯", ["俄罗斯", "莫斯科", "🇷🇺", "russia", "moscow"]),
    ("印度", ["印度", "孟买", "🇮🇳", "india", "mumbai"]),
    ("越南", ["越南", "🇻🇳", "vietnam"]),
    ("泰国", ["泰国", "曼谷", "🇹🇭", "thailand", "bangkok"]),
    ("马来西亚", ["马来西亚", "吉隆坡", "🇲🇾", "malaysia", "kuala lumpur"]),
    ("菲律宾", ["菲律宾", "马尼拉", "🇵🇭", "philippines", "manila"]),
    ("印度尼西亚", ["印度尼西亚", "印尼", "雅加达", "🇮🇩", "indonesia", "jakarta"]),
    ("瑞士", ["瑞士", "苏黎世", "🇨🇭", "switzerland", "zurich"]),
    ("瑞典", ["瑞典", "斯德哥尔摩", "🇸🇪", "sweden", "stockholm"]),
    ("芬兰", ["芬兰", "赫尔辛基", "🇫🇮", "finland", "helsinki"]),
    ("波兰", ["波兰", "华沙", "🇵🇱", "poland", "warsaw"]),
    ("西班牙", ["西班牙", "马德里", "🇪🇸", "spain", "madrid"]),
    ("意大利", ["意大利", "米兰", "🇮🇹", "italy", "milan"]),
    ("土耳其", ["土耳其", "伊斯坦布尔", "🇹🇷", "turkey", "istanbul"]),
    ("巴西", ["巴西", "圣保罗", "🇧🇷", "brazil", "sao paulo"]),
]
REGION_CODES = {
    "JP": "日本", "SG": "新加坡", "HK": "香港", "TW": "台湾", "KR": "韩国",
    "DE": "德国", "US": "美国", "NL": "荷兰", "GB": "英国", "UK": "英国",
    "FR": "法国", "CA": "加拿大", "AU": "澳大利亚", "RU": "俄罗斯",
    "IN": "印度", "VN": "越南", "TH": "泰国", "MY": "马来西亚",
    "PH": "菲律宾", "ID": "印度尼西亚", "CH": "瑞士", "SE": "瑞典",
    "FI": "芬兰", "PL": "波兰", "ES": "西班牙", "IT": "意大利",
    "TR": "土耳其", "BR": "巴西",
}
NEAR_REGIONS = {"日本", "新加坡", "香港", "台湾", "韩国"}
REGION_CAPS = {
    "日本": 45, "新加坡": 25, "香港": 20, "台湾": 15, "韩国": 15,
    "美国": 35, "德国": 30, "荷兰": 20, "英国": 15, "法国": 15,
    "加拿大": 15, "澳大利亚": 10, "未知": 15,
}
REGION_SCORE = {"日本": 10, "新加坡": 10, "香港": 10, "台湾": 9, "韩国": 9,
                "美国": 6, "荷兰": 6, "英国": 6, "法国": 6, "加拿大": 6,
                "澳大利亚": 6, "德国": 4, "未知": 2}


def fetch(url):
    last = None
    for ua in ("sing-box", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": ua})
            return urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "ignore")
        except Exception as e:
            last = e
            time.sleep(2)
    raise last


def b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


def region_of(tag):
    t = str(tag or "")
    low = t.lower()
    for name, keys in REGION_RULES:
        for k in keys:
            if k.lower() in low:
                return name
    for code in re.findall(r"(?<![A-Za-z])([A-Z]{2})(?![A-Za-z])", t):
        if code in REGION_CODES:
            return REGION_CODES[code]
    return "未知"


def has_tls(node):
    tls = node.get("tls") or {}
    return bool(tls.get("enabled"))


def has_reality(node):
    tls = node.get("tls") or {}
    return bool((tls.get("reality") or {}).get("enabled"))


def protocol_score(node):
    ty = node.get("type")
    if ty == "vless":
        if has_reality(node):
            return 20
        return 18 if has_tls(node) else 8
    if ty == "trojan":
        return 16
    if ty == "anytls":
        return 15
    if ty == "hysteria2":
        return 14
    if ty == "tuic":
        return 12
    if ty == "hysteria":
        return 10
    if ty == "shadowsocks":
        return 10
    if ty == "vmess":
        return 6 if has_tls(node) else 2
    return 5


def clean_transport(n):
    # 122: truncated/contaminated ws path = drop the node, do not
    # guess-repair it. parse_link already strips the # remark for
    # link sources, but sing-box.json / clash / vmess nodes bypass
    # it (live sample: path "/tyxyws#telegram--..." -> server 404
    # on upgrade). A path cut mid-token cannot be detected here;
    # the sing-box delay handshake below catches that.
    tr = n.get("transport")
    if tr is None:
        return True
    if not isinstance(tr, dict):
        return False
    ty = tr.get("type")
    if ty not in ("ws", "grpc", "httpupgrade", "http", "quic"):
        return False
    if ty in ("ws", "httpupgrade", "http"):
        path = tr.get("path") or "/"
        if not isinstance(path, str):
            return False
        if ("#" in path or not path.startswith("/")
                or any(c.isspace() or ord(c) < 32 or c == "\\" for c in path)):
            return False
        m = re.search(r"[?&]ed=(\d+)", path)
        if m:
            path = re.sub(r"[?&]ed=\d+", "", path) or "/"
            if ty == "ws" and int(m.group(1)) > 0:
                tr["max_early_data"] = int(m.group(1))
                tr["early_data_header_name"] = "Sec-WebSocket-Protocol"
        tr["path"] = path
    return True


def normalize(node, source):
    n = {k: v for k, v in node.items() if not k.startswith("_")}
    n["_source"] = source
    n["_region"] = region_of(n.get("tag"))
    try:
        n["server_port"] = int(n.get("server_port"))
    except Exception:
        return None
    n["server"] = str(n.get("server") or "").strip().strip("[]")
    # detour points at an outbound that will not exist in the app
    # pool or in the verify chunk; such a node cannot be honestly
    # handshake-verified standalone. Drop it.
    if n.get("detour"):
        return None
    if not clean_transport(n):
        return None
    # 120: flow/transport and reality/transport conflicts are
    # server-side requirements; stripping either guarantees
    # handshake failure while looking legal. Drop the node.
    if has_reality(n) and n.get("transport"):
        return None
    if n.get("flow") and (n.get("transport") or {}).get("type") in (
            "ws", "grpc", "httpupgrade", "http", "quic"):
        return None
    return n


def acceptable(node):
    ty = node.get("type")
    if ty not in ALLOWED_TYPES:
        return False
    server = node.get("server") or ""
    port = node.get("server_port") or 0
    if not server or not (1 <= port <= 65535):
        return False
    low = server.lower()
    if low in ("localhost",) or low.endswith(".local") or low.endswith(".lan"):
        return False
    try:
        ip = ipaddress.ip_address(server)
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            return False
    except ValueError:
        if "." not in server:
            return False
    if ty == "shadowsocks":
        if str(node.get("method") or "").lower() not in SS_METHODS:
            return False
        if not node.get("password"):
            return False
    elif ty in ("vless", "vmess"):
        if not node.get("uuid"):
            return False
        if has_reality(node) and not ((node.get("tls") or {}).get("reality") or {}).get("public_key"):
            return False
        if ty == "vmess" and str(node.get("security") or "auto").lower() in ("none", "zero"):
            return False
    elif ty == "tuic":
        if not node.get("uuid"):
            return False
    elif ty == "hysteria":
        if not (node.get("auth_str") or node.get("password")):
            return False
    else:
        if not node.get("password"):
            return False
    return True


def parse_link(link):
    try:
        scheme = link.split("://")[0].lower()
        rest = link.split("://", 1)[1]
        name = unquote(rest.split("#", 1)[1]) if "#" in rest else scheme
        main = rest.split("#")[0].split("?")[0]
        q = {}
        if "?" in rest:
            q = {k: v[0] for k, v in parse_qs(rest.split("?", 1)[1].split("#")[0]).items()}

        def hp(s):
            s = s.rsplit("@", 1)[-1]
            return s.rsplit(":", 1)[0].strip("[]"), int(s.rsplit(":", 1)[1])

        def tls(host, force=False):
            sec = q.get("security")
            if not force and sec not in ("tls", "reality"):
                return None
            t = {"enabled": True,
                 "server_name": q.get("sni") or q.get("servername") or q.get("peer") or q.get("host") or host}
            if any(str(q.get(k)).lower() in ("1", "true")
                   for k in ("insecure", "allowInsecure", "allow_insecure")):
                t["insecure"] = True
            fp = q.get("fp") or q.get("fingerprint")
            if fp or sec == "reality":
                ok = {"chrome", "firefox", "edge", "safari", "360", "qq",
                      "ios", "android", "random", "randomized"}
                t["utls"] = {"enabled": True, "fingerprint": fp if fp in ok else "chrome"}
            if sec == "reality":
                t["reality"] = {"enabled": True, "public_key": q.get("pbk", ""),
                                "short_id": q.get("sid", "")}
            if q.get("alpn"):
                t["alpn"] = q["alpn"].split(",")
            return t

        def transport(o):
            ty = q.get("type") or q.get("net")
            if ty == "ws":
                raw_path = q.get("path", "/").split("#")[0]
                m = re.search(r"[?&]ed=(\d+)", raw_path)
                clean = re.sub(r"[?&]ed=\d+", "", raw_path) or "/"
                ws = {"type": "ws", "path": clean,
                      "headers": {"Host": q.get("host") or q.get("sni") or ""}}
                if m and int(m.group(1)) > 0:
                    ws["max_early_data"] = int(m.group(1))
                    ws["early_data_header_name"] = "Sec-WebSocket-Protocol"
                o["transport"] = ws
            elif ty == "grpc":
                o["transport"] = {"type": "grpc",
                                  "service_name": q.get("serviceName") or q.get("path") or ""}
            elif ty == "httpupgrade":
                o["transport"] = {"type": "httpupgrade", "path": q.get("path", "/"),
                                  "host": q.get("host", "")}
            elif ty in ("http", "h2"):
                o["transport"] = {"type": "http", "path": q.get("path", "/"),
                                  "host": [q.get("host", "")]}
            elif ty in (None, "", "tcp", "raw", "none"):
                pass
            else:
                # 120: unknown transport left bare = dead node
                # that still passes TCP probe. Drop it.
                return False
            return True

        if scheme == "ss":
            dec = main if "@" in main else b64(main)
            host, port = hp(dec)
            cred = dec.rsplit("@", 1)[0]
            mp = cred if ":" in cred else b64(cred)
            o = {"type": "shadowsocks", "tag": name, "server": host, "server_port": port,
                 "method": mp.split(":")[0], "password": mp.split(":", 1)[1]}
            if q.get("plugin"):
                parts = q["plugin"].split(";")
                o["plugin"] = parts[0]
                if len(parts) > 1:
                    o["plugin_opts"] = ";".join(parts[1:])
            return o
        if scheme in ("trojan", "vless"):
            host, port = hp(main)
            cred = unquote(main.rsplit("@", 1)[0])
            o = {"type": scheme, "tag": name, "server": host, "server_port": port}
            o["password" if scheme == "trojan" else "uuid"] = cred
            t = tls(host, scheme == "trojan")
            if t:
                o["tls"] = t
            if q.get("flow"):
                o["flow"] = q["flow"]
            if not transport(o):
                return None
            return o
        if scheme in ("hysteria2", "hy2"):
            host, port = hp(main)
            o = {"type": "hysteria2", "tag": name, "server": host, "server_port": port,
                 "password": unquote(main.rsplit("@", 1)[0])}
            t = tls(host, True)
            if t:
                o["tls"] = t
            if q.get("obfs"):
                o["obfs"] = {"type": q["obfs"], "password": q.get("obfs-password", "")}
            if q.get("mport"):
                o["server_ports"] = [
                    (x.strip().replace("-", ":") if "-" in x
                     else x.strip() + ":" + x.strip())
                    for x in q["mport"].split(",") if x.strip()]
            if q.get("pinSHA256") and o.get("tls"):
                o["tls"]["certificate_sha256"] = q["pinSHA256"]
            return o
        if scheme == "tuic":
            host, port = hp(main)
            cred = main.rsplit("@", 1)[0]
            o = {"type": "tuic", "tag": name, "server": host, "server_port": port,
                 "uuid": cred.split(":")[0],
                 "password": cred.split(":", 1)[1] if ":" in cred else "",
                 "congestion_control": "bbr", "udp_relay_mode": "native"}
            t = tls(host, True) or {"enabled": True}
            t.setdefault("alpn", ["h3"])
            o["tls"] = t
            return o
        if scheme == "anytls":
            host, port = hp(main)
            o = {"type": "anytls", "tag": name, "server": host, "server_port": port,
                 "password": unquote(main.rsplit("@", 1)[0])}
            t = tls(host, True)
            if t:
                o["tls"] = t
            return o
        if scheme == "vmess":
            jj = json.loads(b64(main))
            host = jj["add"]
            o = {"type": "vmess", "tag": jj.get("ps", name), "server": host,
                 "server_port": int(jj["port"]), "uuid": jj["id"],
                 "security": jj.get("scy") or "auto",
                 "alter_id": int(jj.get("aid") or 0)}
            if jj.get("tls") == "tls":
                o["tls"] = {"enabled": True,
                            "server_name": jj.get("sni") or jj.get("host") or host}
                if str(jj.get("allowInsecure")).lower() in ("1", "true"):
                    o["tls"]["insecure"] = True
                if jj.get("alpn"):
                    o["tls"]["alpn"] = str(jj["alpn"]).split(",")
                fp = jj.get("fp") or jj.get("fingerprint")
                if fp:
                    ok = {"chrome", "firefox", "edge", "safari", "360", "qq",
                          "ios", "android", "random", "randomized"}
                    o["tls"]["utls"] = {"enabled": True,
                                        "fingerprint": fp if fp in ok else "chrome"}
            net = jj.get("net")
            if net == "ws":
                o["transport"] = {"type": "ws", "path": jj.get("path", "/"),
                                  "headers": {"Host": jj.get("host", "")}}
            elif net == "grpc":
                o["transport"] = {"type": "grpc", "service_name": jj.get("path", "")}
            elif net == "httpupgrade":
                o["transport"] = {"type": "httpupgrade",
                                  "path": jj.get("path", "/"),
                                  "host": jj.get("host", "")}
            elif net in ("", "tcp", "raw", None):
                pass
            else:
                return None
            return o
    except Exception:
        return None
    return None


def parse_flow(text, i=0):
    while i < len(text) and text[i] in " \t":
        i += 1
    if i >= len(text):
        return None, i
    c = text[i]
    if c == "{":
        out = {}
        i += 1
        while i < len(text):
            while i < len(text) and text[i] in " \t,":
                i += 1
            if i < len(text) and text[i] == "}":
                return out, i + 1
            m = re.match(r"([^:,{}]+):", text[i:])
            if not m:
                return out, i
            key = m.group(1).strip().strip("\"'")
            i += m.end()
            val, i = parse_flow(text, i)
            out[key] = val
    if c == "[":
        out = []
        i += 1
        while i < len(text):
            while i < len(text) and text[i] in " \t,":
                i += 1
            if i < len(text) and text[i] == "]":
                return out, i + 1
            val, i = parse_flow(text, i)
            out.append(val)
    if c in "\"'":
        j = i + 1
        buf = []
        while j < len(text) and text[j] != c:
            if text[j] == "\\" and j + 1 < len(text):
                j += 1
            buf.append(text[j])
            j += 1
        return "".join(buf), j + 1
    j = i
    while j < len(text) and text[j] not in ",}]":
        j += 1
    raw = text[i:j].strip()
    if raw.lower() in ("true", "false"):
        return raw.lower() == "true", j
    if raw.lower() in ("null", "~", ""):
        return None, j
    try:
        return int(raw), j
    except ValueError:
        return raw, j


def clash_to_node(p):
    ty = str(p.get("type") or "").lower()
    name = str(p.get("name") or ty)
    server = str(p.get("server") or "")
    port = p.get("port")
    sni = p.get("servername") or p.get("sni") or server
    fp = p.get("client-fingerprint") or p.get("fingerprint")

    def mk_tls(force=False):
        if not force and not p.get("tls"):
            return None
        t = {"enabled": True, "server_name": sni}
        if p.get("skip-cert-verify"):
            t["insecure"] = True
        ok = {"chrome", "firefox", "edge", "safari", "360", "qq",
              "ios", "android", "random", "randomized"}
        reality = p.get("reality-opts") or {}
        if fp or reality:
            t["utls"] = {"enabled": True, "fingerprint": fp if fp in ok else "chrome"}
        if reality:
            t["reality"] = {"enabled": True,
                            "public_key": reality.get("public-key", ""),
                            "short_id": str(reality.get("short-id", "") or "")}
        if isinstance(p.get("alpn"), list) and p["alpn"]:
            t["alpn"] = [str(a) for a in p["alpn"]]
        return t

    def mk_transport(o):
        net = str(p.get("network") or "tcp").lower()
        if net == "ws":
            ws = p.get("ws-opts") or {}
            headers = ws.get("headers") or {}
            if ws.get("v2ray-http-upgrade"):
                o["transport"] = {"type": "httpupgrade", "path": ws.get("path", "/"),
                                  "host": headers.get("Host", "")}
            else:
                o["transport"] = {"type": "ws", "path": ws.get("path", "/"),
                                  "headers": {"Host": headers.get("Host", "")}}
        elif net == "grpc":
            grpc = p.get("grpc-opts") or {}
            o["transport"] = {"type": "grpc",
                              "service_name": grpc.get("grpc-service-name", "")}

    base = {"tag": name, "server": server, "server_port": port}
    if ty in ("ss", "shadowsocks"):
        return dict(base, type="shadowsocks", method=p.get("cipher"),
                    password=str(p.get("password") or ""))
    if ty in ("vless", "vmess"):
        o = dict(base, type=ty, uuid=str(p.get("uuid") or ""))
        if ty == "vmess":
            o["security"] = p.get("cipher") or "auto"
            o["alter_id"] = int(p.get("alterId") or 0)
        t = mk_tls()
        if t:
            o["tls"] = t
        if p.get("flow"):
            o["flow"] = p["flow"]
        mk_transport(o)
        return o
    if ty == "trojan":
        o = dict(base, type="trojan", password=str(p.get("password") or ""))
        o["tls"] = mk_tls(True)
        mk_transport(o)
        return o
    if ty in ("hysteria2", "hy2"):
        o = dict(base, type="hysteria2", password=str(p.get("password") or ""))
        o["tls"] = mk_tls(True)
        if p.get("obfs"):
            o["obfs"] = {"type": p["obfs"], "password": p.get("obfs-password", "")}
        return o
    if ty == "hysteria":
        o = dict(base, type="hysteria", auth_str=str(p.get("auth-str") or p.get("password") or ""))
        o["tls"] = mk_tls(True)
        return o
    if ty == "tuic":
        o = dict(base, type="tuic", uuid=str(p.get("uuid") or ""),
                 password=str(p.get("password") or ""),
                 congestion_control="bbr", udp_relay_mode="native")
        t = mk_tls(True)
        t.setdefault("alpn", ["h3"])
        o["tls"] = t
        return o
    if ty == "anytls":
        o = dict(base, type="anytls", password=str(p.get("password") or ""))
        o["tls"] = mk_tls(True)
        return o
    return None


def parse_clash(text):
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.startswith("proxies:"):
            start = i
            break
    if start is None:
        return []
    out = []
    for line in lines[start + 1:]:
        if line and not line[0].isspace() and not line.startswith("-"):
            break
        s = line.strip()
        if s.startswith("- {"):
            try:
                p, _ = parse_flow(s[2:])
                node = clash_to_node(p) if isinstance(p, dict) else None
                if node:
                    out.append(node)
            except Exception:
                continue
    return out


def load_sources():
    per_source = {}
    all_nodes = []

    def add(source, raw_nodes):
        kept = []
        for raw in raw_nodes:
            if not raw:
                continue
            n = normalize(raw, source)
            if n and acceptable(n):
                kept.append(n)
        per_source[source] = {"fetched": len(raw_nodes), "kept": len(kept)}
        print(source, "fetched", len(raw_nodes), "kept", len(kept), flush=True)
        all_nodes.extend(kept)

    try:
        j = json.loads(fetch("https://leidahub.top/sing-box.json"))
        skip = {"selector", "urltest", "direct", "block", "dns"}
        add("leidahub", [o for o in j.get("outbounds", [])
                         if o.get("type") not in skip and o.get("server")])
    except Exception as e:
        per_source["leidahub"] = {"fetched": 0, "kept": 0, "error": str(e)[:120]}
        print("leidahub ERR", e, flush=True)

    try:
        add("ripaojiedian",
            parse_clash(fetch("https://raw.githubusercontent.com/ripaojiedian/freenode/main/clash")))
    except Exception as e:
        per_source["ripaojiedian"] = {"fetched": 0, "kept": 0, "error": str(e)[:120]}
        print("ripaojiedian ERR", e, flush=True)

    for name, url in [
        ("ermaozi", "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt"),
        ("free-nodes", "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub"),
        ("peasoft", "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt"),
    ]:
        try:
            text = fetch(url).strip()
            try:
                dec = b64("".join(text.split()))
                if "://" in dec:
                    text = dec
            except Exception:
                pass
            add(name, [parse_link(l.strip()) for l in text.splitlines() if "://" in l])
        except Exception as e:
            per_source[name] = {"fetched": 0, "kept": 0, "error": str(e)[:120]}
            print(name, "ERR", e, flush=True)
    return all_nodes, per_source


def dedupe(nodes):
    seen = {}
    for n in nodes:
        cred = str(n.get("password", "")) + "|" + str(n.get("uuid", "")) + "|" + str(n.get("auth_str", ""))
        tls = n.get("tls") or {}
        key = (n.get("type"), n.get("server"), n.get("server_port"),
               hashlib.sha256(cred.encode()).hexdigest(),
               tls.get("server_name"), n.get("flow"),
               hashlib.sha256(str(n.get("transport")).encode()).hexdigest(),
               (tls.get("reality") or {}).get("public_key"))
        old = seen.get(key)
        if old is None:
            seen[key] = n
        elif old.get("_region") == "未知" and n.get("_region") != "未知":
            n["_source"] = old["_source"]
            seen[key] = n
    return list(seen.values())


TLS_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
TLS_CTX.check_hostname = False
TLS_CTX.verify_mode = ssl.CERT_NONE


def probe(node):
    start = time.time()
    try:
        sock = socket.create_connection((node["server"], node["server_port"]), timeout=2.5)
    except Exception:
        return node, -1, False
    ms = int((time.time() - start) * 1000)
    tls_ok = False
    if has_tls(node):
        sni = (node.get("tls") or {}).get("server_name") or node["server"]
        try:
            sock.settimeout(2.5)
            wrapped = TLS_CTX.wrap_socket(sock, server_hostname=sni)
            tls_ok = True
            wrapped.close()
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            return node, ms, False
    else:
        sock.close()
    return node, ms, tls_ok


def score(node, ms, tls_ok, udp=False):
    if udp:
        connect, latency = 20, 10
    else:
        connect = 40
        latency = 30.0 if ms <= 50 else max(0.0, 30.0 * (1000 - ms) / 950.0)
    total = connect + latency + protocol_score(node) + REGION_SCORE.get(node["_region"], 5)
    return int(round(total))


def select_tcp(alive, reserve, target=TCP_TARGET, clone_cap=8):
    alive = sorted(alive, key=lambda x: (-x[0]["_score"], x[0]["server"], x[0]["server_port"]))
    chosen, chosen_ids = [], set()
    region_count = collections.Counter()
    type_count = collections.Counter()
    clone_count = collections.Counter()

    def clone_key(node):
        cred = str(node.get("password", "")) + str(node.get("uuid", "")) + str(node.get("auth_str", ""))
        sni = (node.get("tls") or {}).get("server_name", "")
        return (node.get("type"), hashlib.sha256(cred.encode()).hexdigest(), sni)

    def try_take(pool, limit, caps, ss_cap, vmess_cap, de_cap):
        for node, ms, tls_ok in pool:
            if len(chosen) >= limit:
                return
            if id(node) in chosen_ids:
                continue
            region, ty = node["_region"], node["type"]
            if caps and region_count[region] >= caps.get(region, 15):
                continue
            if region == "德国" and region_count[region] >= de_cap:
                continue
            if ty == "shadowsocks" and type_count[ty] >= ss_cap:
                continue
            if ty == "vmess" and type_count[ty] >= vmess_cap:
                continue
            if clone_cap and clone_count[clone_key(node)] >= clone_cap:
                continue
            chosen.append(node)
            clone_count[clone_key(node)] += 1
            chosen_ids.add(id(node))
            region_count[region] += 1
            type_count[ty] += 1

    near = [x for x in alive if x[0]["_region"] in NEAR_REGIONS]
    try_take(near, min(70, target), REGION_CAPS, 75, 20, 30)
    try_take(alive, target, REGION_CAPS, 75, 20, 30)
    if len(chosen) < target:
        try_take(alive, target, None, 75, 20, 30)
    if len(chosen) < target:
        try_take(alive, target, None, target, target, 30)
    if len(chosen) < target:
        try_take(alive, target, None, target, target, target)
    if len(chosen) < target and reserve:
        reserve = sorted(reserve, key=lambda x: (-x[0]["_score"], x[0]["server"]))
        try_take(reserve, target, None, target, target, target)
    return chosen


def select_udp(nodes, target=UDP_TARGET, prescored=False):
    if not prescored:
        for n in nodes:
            n["_latency_ms"] = -1
            n["_tls_ok"] = False
            n["_probe"] = "udp-unverified"
            n["_score"] = score(n, -1, False, udp=True)
    order = {"hysteria2": 0, "tuic": 1, "hysteria": 2}
    nodes = sorted(nodes, key=lambda n: (order.get(n["type"], 3), -n["_score"],
                                         n["server"], n["server_port"]))
    chosen, chosen_ids = [], set()
    region_count = collections.Counter()

    def try_take(pool, limit, de_cap, region_cap):
        for n in pool:
            if len(chosen) >= limit or id(n) in chosen_ids:
                continue
            if n["_region"] == "德国" and region_count[n["_region"]] >= de_cap:
                continue
            if region_cap and region_count[n["_region"]] >= region_cap:
                continue
            chosen.append(n)
            chosen_ids.add(id(n))
            region_count[n["_region"]] += 1

    near = [n for n in nodes if n["_region"] in NEAR_REGIONS]
    try_take(near, min(15, target), 6, 12)
    try_take(nodes, target, 6, 12)
    if len(chosen) < target:
        try_take(nodes, target, target, None)
    return chosen


def find_sing_box():
    for cand in (os.environ.get("SING_BOX_BIN"), shutil.which("sing-box"),
                 os.path.join(BASE, "sing-box"), "/tmp/sing-box-bin"):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _delay_once(port, secret, tag):
    # Same probe the app uses (clashDelay): IP-literal URL so DNS
    # cannot fake-kill, delay > 0 means the kernel really dialed
    # through this exact outbound and got an HTTP response back.
    q = urlencode({"url": HANDSHAKE_URL, "timeout": HANDSHAKE_TIMEOUT_MS})
    req = urllib.request.Request(
        "http://127.0.0.1:%d/proxies/%s/delay?%s" % (port, quote(tag, safe=""), q),
        headers={"Authorization": "Bearer " + secret})
    try:
        with urllib.request.urlopen(req, timeout=HANDSHAKE_TIMEOUT_MS / 1000 + 3) as r:
            delay = int(json.loads(r.read().decode("utf-8", "ignore")).get("delay", -1))
            return delay if delay > 0 else -1
    except Exception:
        return -1


def _verify_chunk(binary, chunk):
    # Returns {id(node): delay_ms} for delay > 0 only. One bad
    # outbound makes sing-box reject the whole config, so a chunk
    # that fails `check` or startup is bisected until the bad
    # node is isolated and dropped; the rest still get verified.
    if not chunk:
        return {}
    port = _free_port()
    secret = secrets.token_hex(16)
    tags = {}
    outbounds = []
    for i, node in enumerate(chunk):
        tag = "cand%04d" % i
        tags[tag] = node
        o = {k: copy.deepcopy(v) for k, v in node.items()
             if not k.startswith("_")}
        o["tag"] = tag
        outbounds.append(o)
    outbounds.append({"type": "direct", "tag": "direct"})
    config = {
        "log": {"level": "error"},
        "outbounds": outbounds,
        "route": {"final": "direct"},
        "experimental": {"clash_api": {
            "external_controller": "127.0.0.1:%d" % port,
            "secret": secret}},
    }
    fd, cfg_path = tempfile.mkstemp(prefix="lines-verify-", suffix=".json")
    proc = None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(config, f)
        os.chmod(cfg_path, 0o600)
        chk = subprocess.run([binary, "check", "-c", cfg_path],
                             capture_output=True, timeout=60)
        if chk.returncode != 0:
            raise RuntimeError("config check failed")
        proc = subprocess.Popen([binary, "run", "-c", cfg_path],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        deadline = time.time() + 15
        up = False
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                req = urllib.request.Request(
                    "http://127.0.0.1:%d/version" % port,
                    headers={"Authorization": "Bearer " + secret})
                with urllib.request.urlopen(req, timeout=2) as r:
                    up = r.status == 200
                if up:
                    break
            except Exception:
                time.sleep(0.3)
        if not up:
            raise RuntimeError("clash api did not come up")

        def test(tag):
            delay = _delay_once(port, secret, tag)
            if delay <= 0:
                delay = _delay_once(port, secret, tag)
            return tag, delay

        out = {}
        with concurrent.futures.ThreadPoolExecutor(HANDSHAKE_WORKERS) as ex:
            for tag, delay in ex.map(test, list(tags)):
                if delay > 0:
                    out[id(tags[tag])] = delay
        return out
    except Exception:
        if len(chunk) == 1:
            return {}
        mid = len(chunk) // 2
        merged = _verify_chunk(binary, chunk[:mid])
        merged.update(_verify_chunk(binary, chunk[mid:]))
        return merged
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        try:
            os.unlink(cfg_path)
        except OSError:
            pass


def handshake_verify(binary, candidates):
    delays = {}
    for i in range(0, len(candidates), HANDSHAKE_CHUNK):
        chunk = candidates[i:i + HANDSHAKE_CHUNK]
        got = _verify_chunk(binary, chunk)
        delays.update(got)
        print("handshake chunk", i // HANDSHAKE_CHUNK,
              "candidates", len(chunk), "delay>0", len(got), flush=True)
    return delays


def main():
    nodes, per_source = load_sources()
    uniq = dedupe(nodes)
    print("deduped", len(uniq), flush=True)
    if len(uniq) < 100:
        print("too few nodes, keep old lines.json", flush=True)
        return 1

    tcp_nodes = [n for n in uniq if n["type"] not in UDP_TYPES]
    udp_nodes = [n for n in uniq if n["type"] in UDP_TYPES]
    with concurrent.futures.ThreadPoolExecutor(128) as ex:
        results = list(ex.map(probe, tcp_nodes))

    alive, reserve, tls_failed, tcp_dead = [], [], 0, 0
    for node, ms, tls_ok in results:
        if ms < 0:
            tcp_dead += 1
            continue
        if has_tls(node) and not tls_ok:
            tls_failed += 1
            continue
        node["_latency_ms"] = ms
        node["_tls_ok"] = bool(tls_ok)
        node["_probe"] = "tcp+tls" if has_tls(node) else "tcp"
        node["_score"] = score(node, ms, tls_ok)
        if node["type"] == "vmess" and not has_tls(node):
            reserve.append((node, ms, tls_ok))
        else:
            alive.append((node, ms, tls_ok))
    print("tcp alive", len(alive), "vmess-plain reserve", len(reserve),
          "tls failed", tls_failed, "tcp dead", tcp_dead, flush=True)
    if len(alive) < 30:
        print("too few alive, keep old lines.json", flush=True)
        return 1

    # 122: oversample, real-handshake verify, keep delay > 0 only.
    # No sing-box binary or too few verified = keep the old
    # lines.json; never publish entrance-alive-only nodes again.
    binary = find_sing_box()
    if not binary:
        print("sing-box binary not found, keep old lines.json", flush=True)
        return 1
    tcp_candidates = select_tcp(alive, reserve, target=TCP_CANDIDATES, clone_cap=4)
    udp_candidates = select_udp(udp_nodes, target=UDP_CANDIDATES)
    candidates = tcp_candidates + udp_candidates
    print("handshake candidates tcp", len(tcp_candidates),
          "udp", len(udp_candidates), flush=True)
    delays = handshake_verify(binary, candidates)
    probe_info = {id(n): (ms, tls_ok) for n, ms, tls_ok in alive + reserve}
    verified_tcp, verified_udp = [], []
    for node in candidates:
        delay = delays.get(id(node), -1)
        if delay <= 0:
            continue
        node["_tcp_ms"] = node.get("_latency_ms", -1)
        node["_handshake_ms"] = delay
        node["_latency_ms"] = delay
        node["_tls_ok"] = True
        node["_probe"] = "sing-box-delay"
        node["_score"] = score(node, delay, True)
        if node["type"] in UDP_TYPES:
            verified_udp.append(node)
        else:
            ms, tls_ok = probe_info.get(id(node), (delay, True))
            verified_tcp.append((node, ms, tls_ok))
    print("handshake verified tcp", len(verified_tcp),
          "udp", len(verified_udp), "of", len(candidates), flush=True)
    if len(verified_tcp) < MIN_VERIFIED_TCP:
        print("too few handshake-verified, keep old lines.json", flush=True)
        return 1

    chosen = (select_tcp(verified_tcp, [], target=TCP_TARGET)
              + select_udp(verified_udp, target=UDP_TARGET, prescored=True))
    chosen.sort(key=lambda n: (-n["_score"], n["server"], n["server_port"]))
    counters = collections.Counter()
    for n in chosen:
        counters[n["_region"]] += 1
        n["tag"] = "%s%02d" % (n["_region"], counters[n["_region"]])

    now = int(time.time())
    doc = {
        "version": 1,
        "updated_at": now,
        "count": len(chosen),
        "verified": "github-actions-sing-box-delay",
        "note": "free public nodes real-handshake verified (sing-box Clash delay > 0) from GitHub Actions runner (overseas); app must re-probe locally",
        "outbounds": chosen,
    }
    lines_path = os.path.join(BASE, "lines.json")
    payload = json.dumps(doc, ensure_ascii=False, indent=1).encode("utf-8")
    with open(lines_path, "wb") as f:
        f.write(payload)

    lat = sorted(n["_latency_ms"] for n in chosen if n["_latency_ms"] >= 0)
    meta = {
        "version": 1,
        "updated_at": now,
        "updated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "count": len(chosen),
        "verified": "github-actions-sing-box-delay",
        "sources": per_source,
        "deduped": len(uniq),
        "tcp_alive": len(alive),
        "handshake_candidates": len(candidates),
        "handshake_verified_tcp": len(verified_tcp),
        "handshake_verified_udp": len(verified_udp),
        "tls_failed": tls_failed,
        "tcp_dead": tcp_dead,
        "selected_tcp": sum(1 for n in chosen if n["type"] not in UDP_TYPES),
        "selected_udp": sum(1 for n in chosen if n["type"] in UDP_TYPES),
        "regions": dict(collections.Counter(n["_region"] for n in chosen).most_common()),
        "protocols": dict(collections.Counter(n["type"] for n in chosen).most_common()),
        "latency_ms": {
            "min": lat[0] if lat else None,
            "median": lat[len(lat) // 2] if lat else None,
            "max": lat[-1] if lat else None,
        },
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    with open(os.path.join(BASE, "lines.meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1)
    print("lines", len(chosen), "regions", meta["regions"],
          "protocols", meta["protocols"], "latency", meta["latency_ms"], flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
