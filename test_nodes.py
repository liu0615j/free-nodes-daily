#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""测速：用 Xray 真实走一遍节点，去 https://www.gstatic.com/generate_204
只留能连通的。TCP 通不算数，必须能出网才算活。
用法: python3 test_nodes.py [nodes.txt] [alive.txt]
"""
import base64, json, os, re, subprocess, sys, time, socket, urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

XRAY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools", "old", "xray")
TEST_URL = "https://www.gstatic.com/generate_204"
TIMEOUT = 7
WORKERS = 12

def b64decode(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")

def parse_vless(url):
    p = urllib.parse.urlparse(url)
    q = urllib.parse.parse_qs(p.query)
    g = lambda k, d="": q.get(k, [d])[0]
    stream = {"network": g("type", "tcp")}
    sec = g("security", "none")
    if sec == "tls":
        stream["security"] = "tls"
        stream["tlsSettings"] = {"serverName": g("sni", p.hostname or ""), "allowInsecure": True}
    elif sec == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": g("sni", p.hostname or ""), "fingerprint": g("fp", "chrome"),
            "shortId": g("sid", ""), "publicKey": g("pbk", g("pb", "")), "show": False}
    net = stream["network"]
    if net == "ws":
        stream["wsSettings"] = {"path": g("path", "/"), "headers": {"Host": g("host", g("sni", p.hostname or ""))}}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": g("serviceName", ""), "multiMode": False}
    elif net == "tcp":
        if g("headerType") == "http":
            stream["tcpSettings"] = {"header": {"type": "http", "request": {"path": [g("path", "/")], "headers": {"Host": [g("host", "")]}}}}
    user = {"id": urllib.parse.unquote(p.username or ""), "encryption": g("encryption", "none")}
    if g("flow"): user["flow"] = g("flow")
    return {"protocol": "vless", "settings": {"vnext": [{"address": p.hostname, "port": p.port or 443, "users": [user]}]}, "streamSettings": stream}

def parse_vmess(url):
    try:
        d = json.loads(b64decode(url[8:].split("#")[0]))
    except Exception:
        return None
    stream = {"network": d.get("net", "tcp")}
    if d.get("tls") == "tls":
        stream["security"] = "tls"
        stream["tlsSettings"] = {"serverName": d.get("sni") or d.get("host") or d.get("add", ""), "allowInsecure": True}
    if stream["network"] == "ws":
        stream["wsSettings"] = {"path": d.get("path", "/"), "headers": {"Host": d.get("host", "")}}
    elif stream["network"] == "grpc":
        stream["grpcSettings"] = {"serviceName": d.get("path", ""), "multiMode": False}
    return {"protocol": "vmess", "settings": {"vnext": [{"address": d.get("add"), "port": int(d.get("port", 443)), "users": [{"id": d.get("id"), "alterId": int(d.get("aid", 0)), "security": d.get("scy", "auto")}]}]}, "streamSettings": stream}

def parse_ss(url):
    body = url[5:].split("#")[0].split("/")[0]
    # ss://method:password@host:port  或全 base64
    if "@" not in body:
        try: body = b64decode(body)
        except Exception: return None
    # 可能是 base64(method:password)@host:port
    if "@" in body:
        left, right = body.rsplit("@", 1)
        if ":" not in left and left:
            try: left = b64decode(left)
            except Exception: pass
        m = re.match(r"([^:]+):(.+)", left)
        h = re.match(r"([^:]+):(\d+)", right)
        if not m or not h: return None
        method, password, host, port = m.group(1), m.group(2), h.group(1), int(h.group(2))
    else:
        return None
    if not method or not password or not host: return None
    return {"protocol": "shadowsocks", "settings": {"servers": [{"address": host, "port": port, "method": method, "password": password, "uot": False}]}, "streamSettings": {"network": "tcp"}}

def parse_trojan(url):
    p = urllib.parse.urlparse(url)
    q = urllib.parse.parse_qs(p.query)
    g = lambda k, d="": q.get(k, [d])[0]
    stream = {"network": g("type", "tcp"), "security": "tls",
              "tlsSettings": {"serverName": g("sni", p.hostname or ""), "allowInsecure": True}}
    return {"protocol": "trojan", "settings": {"servers": [{"address": p.hostname, "port": p.port or 443, "password": urllib.parse.unquote(p.username or ""), "email": ""}]}, "streamSettings": stream}

def parse_node(line):
    line = line.strip()
    if line.startswith("vless://"): return parse_vless(line)
    if line.startswith("vmess://"): return parse_vmess(line)
    if line.startswith("ss://"): return parse_ss(line)
    if line.startswith("trojan://"): return parse_trojan(line)
    return None  # hysteria2 / anytls 等 Xray 不支持，先不测，直接丢掉

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

import threading
# 本机直连会被出口拦截，所以 Xray 不能直连节点。
# 办法：本地起一个转发口，Xray 连 127.0.0.1，转发口再用 CONNECT 走本机出口代理连节点。
# 代理账号只从环境变量读，不写进任何文件、不上传。
_PROXY = urllib.parse.urlparse(os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or os.environ.get("http_proxy") or "")
_PROXY_AUTH = base64.b64encode(f"{_PROXY.username or ''}:{_PROXY.password or ''}".encode()).decode() if _PROXY.hostname else ""

def _tunnel_to(host, port):
    s = socket.create_connection((_PROXY.hostname, _PROXY.port or 3128), timeout=5)
    s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Authorization: Basic {_PROXY_AUTH}\r\n\r\n".encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        d = s.recv(4096)
        if not d:
            raise Exception("proxy closed")
        resp += d
    if b"200" not in resp.split(b"\r\n")[0]:
        raise Exception(resp[:200])
    return s

def _pipe(a, b):
    try:
        while True:
            d = a.recv(8192)
            if not d:
                break
            b.sendall(d)
    except Exception:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except Exception:
        pass

def start_forwarder(host, port):
    """返回 (本地端口, server socket)。Xray 改连本地口，流量经 CONNECT 转到真节点。"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    lp = srv.getsockname()[1]
    def accept_loop():
        while True:
            try:
                conn, _ = srv.accept()
            except Exception:
                break
            def handle(c):
                try:
                    up = _tunnel_to(host, port)
                    threading.Thread(target=_pipe, args=(c, up), daemon=True).start()
                    threading.Thread(target=_pipe, args=(up, c), daemon=True).start()
                except Exception:
                    try:
                        c.close()
                    except Exception:
                        pass
            threading.Thread(target=handle, args=(conn,), daemon=True).start()
    threading.Thread(target=accept_loop, daemon=True).start()
    return lp, srv

def test_one(args):
    idx, line = args
    out = parse_node(line)
    if not out:
        return idx, line, False, 0
    # 有代理环境变量(我这边沙箱)才走本地转发口；没代理(GitHub Actions 里)
    # 就直接连节点，不走转发，否则在 Actions 里会全测成 0 个。
    srv = None
    try:
        if _PROXY.hostname:
            if out["protocol"] in ("vless", "vmess"):
                addr = out["settings"]["vnext"][0]["address"]
                p = out["settings"]["vnext"][0]["port"]
                lp, srv = start_forwarder(addr, p)
                out["settings"]["vnext"][0]["address"] = "127.0.0.1"
                out["settings"]["vnext"][0]["port"] = lp
            elif out["protocol"] in ("shadowsocks", "trojan"):
                addr = out["settings"]["servers"][0]["address"]
                p = out["settings"]["servers"][0]["port"]
                lp, srv = start_forwarder(addr, p)
                out["settings"]["servers"][0]["address"] = "127.0.0.1"
                out["settings"]["servers"][0]["port"] = lp
    except Exception:
        if srv:
            try:
                srv.close()
            except Exception:
                pass
        return idx, line, False, 0
    port = free_port()
    cfg = {"log": {"loglevel": "none"}, "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
           "outbounds": [dict(out, tag="proxy"), {"protocol": "freedom", "tag": "direct"}]}
    cfgpath = f"/tmp/xray-test-{port}.json"
    with open(cfgpath, "w") as f: json.dump(cfg, f)
    proc = subprocess.Popen([XRAY, "run", "-c", cfgpath], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        t0 = time.time()
        # 等 socks 口起来
        for _ in range(20):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5): break
            except Exception:
                time.sleep(0.15)
        else:
            return idx, line, False, 0
        r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--socks5-hostname", f"127.0.0.1:{port}", "--max-time", str(TIMEOUT), TEST_URL],
                           capture_output=True, text=True, timeout=TIMEOUT + 5)
        dt = int((time.time() - t0) * 1000)
        return idx, line, r.stdout.strip() in ("200", "204", "301", "302"), dt
    except Exception:
        return idx, line, False, 0
    finally:
        proc.terminate()
        try: proc.wait(timeout=3)
        except Exception: proc.kill()
        try: os.remove(cfgpath)
        except Exception: pass
        if srv:
            try: srv.close()
            except Exception: pass

def filter_alive(lines):
    """真测速后只留能用的，按延迟从快到慢排。返回 [(ms, line), ...]"""
    alive = []
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = {ex.submit(test_one, (i, l)): i for i, l in enumerate(lines)}
        for fut in as_completed(futs):
            idx, line, ok, ms = fut.result()
            if ok:
                alive.append((ms, line))
    alive.sort(key=lambda x: x[0])
    return alive

def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "nodes.txt"
    dst = sys.argv[2] if len(sys.argv) > 2 else "alive.txt"
    lines = [l.strip() for l in open(src, encoding="utf-8", errors="ignore") if l.strip()]
    print(f"共 {len(lines)} 个，开始真测速…", flush=True)
    alive = []
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = {ex.submit(test_one, (i, l)): i for i, l in enumerate(lines)}
        done = 0
        for fut in as_completed(futs):
            idx, line, ok, ms = fut.result()
            done += 1
            if ok: alive.append((ms, line))
            if done % 50 == 0 or done == len(lines):
                print(f"已测 {done}/{len(lines)}，活着 {len(alive)} 个", flush=True)
    alive.sort(key=lambda x: x[0])
    with open(dst, "w", encoding="utf-8") as f:
        f.write("\n".join(l for _, l in alive) + ("\n" if alive else ""))
    print(f"结果：{len(alive)}/{len(lines)} 个能用，写到 {dst}")
    for ms, l in alive[:10]:
        print(f"  {ms}ms {l[:90]}")

if __name__ == "__main__":
    main()
