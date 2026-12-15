#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 nodes.txt (ss/vless/vmess/trojan URI) 转成 Clash YAML，供 Shadowrocket/Clash 直接订阅。
用法: python3 to_clash.py [nodes.txt] [clash.yaml]
collect.py 每天跑完也会调 convert_lines() 生成 clash.yaml。
"""
import base64, json, re, sys, urllib.parse
from datetime import datetime, timezone
import yaml

def b64decode(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")

def name_of(url, default):
    frag = urllib.parse.urlparse(url).fragment
    if frag:
        n = urllib.parse.unquote(frag).strip()
        if n: return n
    return default

def parse_ss(url):
    body = url[5:].split("#")[0].split("?")[0].split("/")[0]
    if "@" not in body:
        try: body = b64decode(body)
        except Exception: return None
    if "@" not in body: return None
    left, right = body.rsplit("@", 1)
    if ":" not in left and left:
        try: left = b64decode(left)
        except Exception: pass
    m = re.match(r"([^:]+):(.+)", left)
    h = re.match(r"(.+):(\d+)$", right)
    if not m or not h: return None
    return {"type": "ss", "server": h.group(1), "port": int(h.group(2)),
            "cipher": m.group(1), "password": m.group(2), "udp": True}

def parse_vmess(url):
    try: d = json.loads(b64decode(url[8:].split("#")[0]))
    except Exception: return None
    p = {"type": "vmess", "server": d.get("add"), "port": int(d.get("port", 443)),
         "uuid": d.get("id"), "alterId": int(d.get("aid", 0)), "cipher": d.get("scy", "auto"), "udp": True}
    net = d.get("net", "tcp")
    if net: p["network"] = net
    if d.get("tls") == "tls":
        p["tls"] = True
        p["servername"] = d.get("sni") or d.get("host") or d.get("add", "")
        p["skip-cert-verify"] = True
    if net == "ws":
        p["ws-opts"] = {"path": d.get("path", "/")}
        if d.get("host"): p["ws-opts"]["headers"] = {"Host": d.get("host")}
    elif net == "grpc":
        p["grpc-opts"] = {"grpc-service-name": d.get("path", "")}
    return p if p["server"] and p["uuid"] else None

def parse_vless(url):
    pr = urllib.parse.urlparse(url)
    q = urllib.parse.parse_qs(pr.query)
    g = lambda k, d="": q.get(k, [d])[0]
    p = {"type": "vless", "server": pr.hostname, "port": pr.port or 443,
         "uuid": urllib.parse.unquote(pr.username or ""), "udp": True}
    if g("flow"): p["flow"] = g("flow")
    net = g("type", "tcp")
    if net: p["network"] = net
    sec = g("security", "none")
    if sec == "tls":
        p["tls"] = True
        p["servername"] = g("sni", pr.hostname or "")
        p["skip-cert-verify"] = True
        if g("fp"): p["fingerprint"] = g("fp")
    elif sec == "reality":
        p["tls"] = True
        p["servername"] = g("sni", pr.hostname or "")
        p["skip-cert-verify"] = True
        if g("fp"): p["fingerprint"] = g("fp")
        ro = {}
        if g("pbk") or g("pb"): ro["public-key"] = g("pbk", g("pb"))
        if g("sid"): ro["short-id"] = g("sid")
        if ro: p["reality-opts"] = ro
    if net == "ws":
        p["ws-opts"] = {"path": g("path", "/")}
        host = g("host", g("sni", ""))
        if host: p["ws-opts"]["headers"] = {"Host": host}
    elif net == "grpc":
        p["grpc-opts"] = {"grpc-service-name": g("serviceName", "")}
    return p if p["server"] and p["uuid"] else None

def parse_trojan(url):
    pr = urllib.parse.urlparse(url)
    q = urllib.parse.parse_qs(pr.query)
    g = lambda k, d="": q.get(k, [d])[0]
    p = {"type": "trojan", "server": pr.hostname, "port": pr.port or 443,
         "password": urllib.parse.unquote(pr.username or ""), "udp": True,
         "sni": g("sni", pr.hostname or ""), "skip-cert-verify": True}
    net = g("type", "tcp")
    if net: p["network"] = net
    if net == "ws":
        p["ws-opts"] = {"path": g("path", "/")}
        if g("host"): p["ws-opts"]["headers"] = {"Host": g("host")}
    return p if p["server"] and p["password"] else None

def parse_hysteria2(url):
    pr = urllib.parse.urlparse(url)
    q = urllib.parse.parse_qs(pr.query)
    g = lambda k, d="": q.get(k, [d])[0]
    p = {"type": "hysteria2", "server": pr.hostname, "port": pr.port or 443,
         "password": urllib.parse.unquote(pr.username or ""), "udp": True,
         "sni": g("sni", g("peer", pr.hostname or "")),
         "skip-cert-verify": g("insecure", g("allowInsecure", "0")) in ("1", "true")}
    if g("obfs"):
        p["obfs"] = g("obfs")
        p["obfs-password"] = g("obfs-password", g("obfs_password"))
    if g("alpn"):
        p["alpn"] = g("alpn").split(",")
    return p if p["server"] and p["password"] else None

def parse_tuic(url):
    pr = urllib.parse.urlparse(url)
    q = urllib.parse.parse_qs(pr.query)
    g = lambda k, d="": q.get(k, [d])[0]
    p = {"type": "tuic", "server": pr.hostname, "port": pr.port or 443,
         "uuid": urllib.parse.unquote(pr.username or ""),
         "password": urllib.parse.unquote(pr.password or ""), "udp": True,
         "sni": g("sni", pr.hostname or ""),
         "skip-cert-verify": g("allow_insecure", g("insecure", "0")) in ("1", "true"),
         "congestion-controller": g("congestion_control", g("congestion-controller", "bbr")),
         "udp-relay-mode": g("udp_relay_mode", "native")}
    if g("alpn"):
        p["alpn"] = g("alpn").split(",")
    return p if p["server"] and p["uuid"] else None

def parse_anytls(url):
    pr = urllib.parse.urlparse(url)
    q = urllib.parse.parse_qs(pr.query)
    g = lambda k, d="": q.get(k, [d])[0]
    p = {"type": "anytls", "server": pr.hostname, "port": pr.port or 443,
         "password": urllib.parse.unquote(pr.username or ""), "udp": True,
         "sni": g("sni", pr.hostname or ""),
         "skip-cert-verify": g("insecure", g("allowInsecure", "0")) in ("1", "true")}
    return p if p["server"] and p["password"] else None

def parse(line):
    line = line.strip()
    if line.startswith("ss://"): return parse_ss(line)
    if line.startswith("vmess://"): return parse_vmess(line)
    if line.startswith("vless://"): return parse_vless(line)
    if line.startswith("trojan://"): return parse_trojan(line)
    if line.startswith(("hysteria2://", "hy2://")): return parse_hysteria2(line)
    if line.startswith("tuic://"): return parse_tuic(line)
    if line.startswith("anytls://"): return parse_anytls(line)
    return None

def convert_lines(lines, dst):
    """lines 是节点 URI 列表，返回转成的节点数。"""
    proxies = []
    seen = set()
    skipped = 0
    for i, l in enumerate(lines):
        p = parse(l)
        if not p:
            skipped += 1
            continue
        nm = name_of(l, f"node-{i+1}")
        base = nm
        n = 2
        while nm in seen:
            nm = f"{base}-{n}"
            n += 1
        seen.add(nm)
        p["name"] = nm
        proxies.append(p)
    names = [p["name"] for p in proxies]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cfg = {
        "port": 7890, "socks-port": 7891, "allow-lan": False, "mode": "rule",
        "log-level": "info", "external-controller": "127.0.0.1:9090",
        "proxies": proxies,
        "proxy-groups": [
            {"name": "PROXY", "type": "select", "proxies": names},
            {"name": "自动选择", "type": "url-test", "proxies": names,
             "url": "http://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50},
        ],
        "rules": ["GEOIP,CN,DIRECT", "MATCH,PROXY"],
    }
    with open(dst, "w", encoding="utf-8") as f:
        f.write(f"# 每天免费节点 - Clash 订阅转换版\n# 更新时间: {now}\n"
                f"# 节点数量: {len(proxies)} 个 (原始 {len(lines)} 个, 跳过 {skipped} 个)\n"
                f"# 来源: https://github.com/liu0615j/free-nodes-daily\n"
                f"# 用法: Shadowrocket 里 + -> Subscribe, 粘贴这个文件的链接即可\n")
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    return len(proxies)

if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else "nodes.txt"
    dst = sys.argv[2] if len(sys.argv) > 2 else "clash.yaml"
    lines = [l.strip() for l in open(src, encoding="utf-8", errors="ignore") if l.strip()]
    n = convert_lines(lines, dst)
    print(f"转成 {n}/{len(lines)} 个，写到 {dst}")
