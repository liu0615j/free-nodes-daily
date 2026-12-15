#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
每天节点收集：公开来源 + 你自己的不公开来源，一起抓、一起去重、一起测速。

公开来源：写在 PUBLIC_SOURCES 里，任何人都能访问的公开订阅文件。
不公开来源：只抓你自己有权使用的订阅（比如你买的机场订阅、你自己的
私有仓库 raw 链接）。链接不写进代码，只能通过下面三种方式传进来：
  1. 环境变量 PRIVATE_NODE_SOURCES（多个链接用换行分隔；GitHub Actions
     里对应仓库 Secret，见 .github/workflows/update.yml）
  2. 本地文件 private_sources.txt（一行一个链接，已被 .gitignore 忽略）
  3. 环境变量 PRIVATE_NODE_LINES（直接贴节点 URI，一行一个）
本地文件路径也可以当来源（比如 private_sources.txt 里写一个本地文件名）。

输出分三份，互不污染：
  - 公开：  nodes.txt / all / clash.yaml / README.md（仓库根目录，可提交）
  - 私有：  private/nodes.txt / private/all / private/clash.yaml（只在本地）
  - 合并：  combined/nodes.txt / combined/all / combined/clash.yaml（只在本地）
private/ 和 combined/ 已被 .gitignore 忽略，workflow 也只提交公开那四份，
所以你的私有节点不会被推到这个公开仓库里。自己用就订阅 combined/ 那份。

支持的订阅格式：纯节点 URI 列表、整份 base64、Clash YAML（proxies:）。
测速筛选：先预筛掉地址不合法/指向内网的节点，再真实走一遍每个节点
去 generate_204（vless/vmess/ss/trojan 用 Xray，hysteria2/tuic/anytls
用 sing-box），能出网才算活；最后按延迟排序，丢掉太慢的和同一服务器
过多的，只留最快的一批（参数见 MAX_* 环境变量）。

用法：
  python3 collect.py              # 公开+私有一起抓，测速，写三份输出
  python3 collect.py --no-test    # 不测速，只抓取去重
  python3 collect.py --public-only
  python3 collect.py --private-only

警告：免费公开节点不要用来登录网银/支付/重要账号。
"""
import argparse
import base64
import ipaddress
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))

# 顺序按质量排：测速候选超上限时优先保留靠前的来源。
# 2026-12-15 逐个核实过：都在更新、文件里确实是节点列表。
PUBLIC_SOURCES = [
    # thejohnbernard/danhiil - 每 15 分钟重建，已实测筛选
    "https://raw.githubusercontent.com/thejohnbernard/danhiil/main/output/danhiil.txt",
    # Pawdroid/Free-servers - 6 小时更新一次
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    # ermaozi/get_subscribe - 只取它筛过的 reachable 列表
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/reachable/v2ray.txt",
    # free18/v2ray - 每天自动刷新
    "https://raw.githubusercontent.com/free18/v2ray/main/v.txt",
    # peasoft/NoMoreWalls - 自动抓取合并互联网上的公开节点
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    # NiREvil/vless - SSTime 节点列表
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",
    # V2RayAggregator - 公开节点聚合
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity.txt",
    # awesome-vpn - 每天更新
    "https://raw.githubusercontent.com/awesome-vpn/awesome-vpn/master/all",
]

# 筛选参数（可用环境变量覆盖）
MAX_TEST_CANDIDATES = int(os.environ.get("MAX_TEST_CANDIDATES", "1800"))
MAX_OUTPUT_NODES = int(os.environ.get("MAX_OUTPUT_NODES", "400"))
MAX_LATENCY_MS = int(os.environ.get("MAX_LATENCY_MS", "4000"))
MAX_PER_HOST = int(os.environ.get("MAX_PER_HOST", "5"))

PREFIXES = ("vmess://", "vless://", "trojan://", "ss://", "ssr://",
            "hysteria2://", "hysteria://", "tuic://", "anytls://")
NODE_RE = re.compile(
    r"(?:vmess|vless|trojan|ss|ssr|hysteria2|hysteria|tuic|anytls)://[^\s'\"<>]+")

XRAY_URL = "https://github.com/XTLS/Xray-core/releases/download/v1.8.24/Xray-linux-64.zip"
# sing-box 测 hysteria2/tuic/anytls（Xray 不支持这三类）
SINGBOX_URL = ("https://github.com/SagerNet/sing-box/releases/download/"
               "v1.11.15/sing-box-1.11.15-linux-amd64.tar.gz")
MAX_FETCH_BYTES = 10 * 1024 * 1024


# ---------- 抓取 ----------

def fetch(source):
    """source 是 http(s) 链接、file:// 链接或本地文件路径，返回文本。"""
    if source.startswith(("http://", "https://")):
        req = urllib.request.Request(source, headers={
            "User-Agent": "Mozilla/5.0",
            "Accept": "text/plain, text/yaml, */*",
        })
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read(MAX_FETCH_BYTES + 1)
        if len(raw) > MAX_FETCH_BYTES:
            raise ValueError("订阅文件超过 10MB，已跳过")
        return raw.decode("utf-8", errors="ignore")
    path = source[7:] if source.startswith("file://") else source
    if not os.path.isabs(path):
        path = os.path.join(HERE, path)
    with open(path, encoding="utf-8", errors="ignore") as f:
        return f.read()


def split_sources(text):
    """环境变量里的来源列表：换行分隔（也兼容逗号/分号，链接里带这些字符时请用换行）。"""
    return [s.strip() for s in re.split(r"[\n,;]+", text or "") if s.strip()]


def private_sources():
    sources = split_sources(os.environ.get("PRIVATE_NODE_SOURCES", ""))
    local_file = os.environ.get(
        "PRIVATE_SOURCES_FILE", os.path.join(HERE, "private_sources.txt"))
    if os.path.exists(local_file):
        with open(local_file, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    sources.append(line)
    # 去重保序
    return list(dict.fromkeys(sources))


# ---------- 解析 ----------

def try_b64_decode(text):
    cleaned = re.sub(r"\s+", "", text.strip())
    if len(cleaned) < 20 or "://" in cleaned:
        return None
    try:
        padded = cleaned + "=" * (-len(cleaned) % 4)
        decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
    except Exception:
        return None
    return decoded if "://" in decoded else None


def extract_nodes(text, depth=0):
    """从一段文本里抠出所有节点 URI：纯列表、base64、Clash YAML 都认。"""
    if not text or depth > 2:
        return []
    nodes = [m.group(0).rstrip(")],;") for m in NODE_RE.finditer(text)]
    if nodes:
        return nodes
    decoded = try_b64_decode(text)
    if decoded:
        return extract_nodes(decoded, depth + 1)
    if "proxies:" in text:
        return clash_yaml_to_nodes(text)
    # 每行单独可能是 base64
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            out.extend(extract_nodes(line, depth + 1))
    return out


def _frag(name):
    return "#" + urllib.parse.quote(str(name)) if name else ""


def _clash_proxy_to_node(p):
    """把 Clash YAML 里的一个 proxy 转回节点 URI，转不了返回 None。"""
    if not isinstance(p, dict):
        return None
    typ = str(p.get("type", "")).lower()
    server, port, name = p.get("server"), p.get("port"), p.get("name", "")
    if not server or not port:
        return None
    try:
        if typ == "ss":
            userinfo = base64.urlsafe_b64encode(
                f"{p['cipher']}:{p['password']}".encode()).decode().rstrip("=")
            return f"ss://{userinfo}@{server}:{port}{_frag(name)}"
        if typ in ("trojan", "hysteria2", "hy2"):
            scheme = "trojan" if typ == "trojan" else "hysteria2"
            q = {}
            if p.get("sni"):
                q["sni"] = p["sni"]
            if p.get("skip-cert-verify"):
                q["insecure"] = "1"
            if typ == "trojan" and p.get("network"):
                q["type"] = p["network"]
            if p.get("obfs"):
                q["obfs"] = p["obfs"]
                q["obfs-password"] = p.get("obfs-password", "")
            qs = ("?" + urllib.parse.urlencode(q)) if q else ""
            pw = urllib.parse.quote(str(p["password"]), safe="")
            return f"{scheme}://{pw}@{server}:{port}{qs}{_frag(name)}"
        if typ == "vless":
            q = {"encryption": "none", "type": p.get("network", "tcp")}
            if p.get("flow"):
                q["flow"] = p["flow"]
            ro = p.get("reality-opts") or {}
            if ro.get("public-key"):
                q["security"] = "reality"
                q["pbk"] = ro["public-key"]
                if ro.get("short-id"):
                    q["sid"] = ro["short-id"]
            elif p.get("tls"):
                q["security"] = "tls"
            if p.get("servername") or p.get("sni"):
                q["sni"] = p.get("servername") or p.get("sni")
            if p.get("client-fingerprint") or p.get("fingerprint"):
                q["fp"] = p.get("client-fingerprint") or p.get("fingerprint")
            ws = p.get("ws-opts") or {}
            if ws.get("path"):
                q["path"] = ws["path"]
            host = (ws.get("headers") or {}).get("Host")
            if host:
                q["host"] = host
            grpc = p.get("grpc-opts") or {}
            if grpc.get("grpc-service-name"):
                q["serviceName"] = grpc["grpc-service-name"]
            return (f"vless://{p['uuid']}@{server}:{port}"
                    f"?{urllib.parse.urlencode(q)}{_frag(name)}")
        if typ == "vmess":
            ws = p.get("ws-opts") or {}
            d = {
                "v": "2", "ps": str(name), "add": str(server),
                "port": str(port), "id": str(p["uuid"]),
                "aid": str(p.get("alterId", 0)),
                "scy": p.get("cipher", "auto"),
                "net": p.get("network", "tcp"), "type": "none",
                "host": (ws.get("headers") or {}).get("Host", ""),
                "path": ws.get("path", ""),
                "tls": "tls" if p.get("tls") else "",
                "sni": p.get("servername") or p.get("sni") or "",
            }
            return "vmess://" + base64.b64encode(
                json.dumps(d).encode()).decode()
        if typ == "tuic":
            q = {}
            if p.get("sni"):
                q["sni"] = p["sni"]
            if p.get("alpn"):
                alpn = p["alpn"]
                q["alpn"] = ",".join(alpn) if isinstance(alpn, list) else alpn
            if p.get("congestion-controller"):
                q["congestion_control"] = p["congestion-controller"]
            qs = ("?" + urllib.parse.urlencode(q)) if q else ""
            pw = urllib.parse.quote(str(p.get("password", "")), safe="")
            return f"tuic://{p['uuid']}:{pw}@{server}:{port}{qs}{_frag(name)}"
    except Exception:
        return None
    return None


def clash_yaml_to_nodes(text):
    try:
        import yaml
    except ImportError:
        print("警告: 没装 pyyaml，Clash YAML 格式的订阅解析不了"
              "（pip install pyyaml，或换成 v2ray 格式的订阅链接）", flush=True)
        return []
    try:
        cfg = yaml.safe_load(text) or {}
    except Exception:
        return []
    nodes = []
    for proxy in cfg.get("proxies") or []:
        node = _clash_proxy_to_node(proxy)
        if node:
            nodes.append(node)
    return nodes


def dedupe(nodes):
    """按节点本体去重（忽略 #后面的名字），保序。"""
    seen, out = set(), []
    for node in nodes:
        key = node.split("#", 1)[0]
        if key not in seen:
            seen.add(key)
            out.append(node)
    return out


def node_host_port(node):
    """取出节点的服务器地址和端口，取不到返回 (None, None)。"""
    try:
        if node.startswith("vmess://"):
            body = node[8:].split("#")[0]
            body += "=" * (-len(body) % 4)
            d = json.loads(base64.b64decode(body).decode("utf-8", "ignore"))
            return d.get("add"), int(d.get("port") or 443)
        p = urllib.parse.urlparse(node)
        return p.hostname, p.port or 443
    except Exception:
        return None, None


def valid_node(node):
    """测速前预筛：地址/端口不合法、指向内网或本机的节点直接丢掉，
    省测速时间，也避免订阅里混进指向局域网的节点。"""
    host, port = node_host_port(node)
    if not host or not port or not (1 <= port <= 65535):
        return False
    host = host.strip().lower()
    if host in ("localhost",) or host.endswith((".local", ".example",
                                                 ".invalid", ".test")):
        return False
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_global
    except ValueError:
        return "." in host and not host.startswith((".", "-"))


def post_filter(alive):
    """alive 是 [(延迟ms, 节点), ...] 已按延迟排序。
    丢掉太慢的、同一服务器过多的，只留最快的一批，订阅更好用。"""
    out, per_host = [], {}
    for ms, node in alive:
        if ms > MAX_LATENCY_MS:
            continue
        host, _ = node_host_port(node)
        host = (host or "").lower()
        if per_host.get(host, 0) >= MAX_PER_HOST:
            continue
        per_host[host] = per_host.get(host, 0) + 1
        out.append((ms, node))
        if len(out) >= MAX_OUTPUT_NODES:
            break
    return out


def collect(sources, label, redact=False):
    """抓一组来源。redact=True 时日志不打印链接本身（私有链接带 token）。"""
    nodes, logs = [], []
    for i, source in enumerate(sources, 1):
        shown = f"{label}来源 #{i}" if redact else source
        try:
            found = extract_nodes(fetch(source))
            nodes.extend(found)
            logs.append(f"{shown} -> {len(found)} 个")
        except Exception as e:
            logs.append(f"{shown} -> 失败: {type(e).__name__}: {e}")
    return dedupe(nodes), logs


# ---------- 测速 ----------

def ensure_xray():
    xray = os.path.join(HERE, "tools", "old", "xray")
    if os.path.exists(xray):
        return True
    try:
        os.makedirs(os.path.dirname(xray), exist_ok=True)
        zpath = os.path.join(HERE, "tools", "xray.zip")
        print("下载 Xray ...", flush=True)
        urllib.request.urlretrieve(XRAY_URL, zpath)
        with zipfile.ZipFile(zpath) as z:
            z.extract("xray", os.path.dirname(xray))
        os.chmod(xray, 0o755)
        print("Xray 下好了", flush=True)
        return True
    except Exception as e:
        print(f"Xray 下载失败，本次只收集不测速: {e}", flush=True)
        return False


def ensure_singbox():
    path = os.path.join(HERE, "tools", "sing-box")
    if os.path.exists(path):
        return True
    try:
        import tarfile
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tpath = os.path.join(HERE, "tools", "sing-box.tar.gz")
        print("下载 sing-box ...", flush=True)
        urllib.request.urlretrieve(SINGBOX_URL, tpath)
        with tarfile.open(tpath) as tar:
            member = next(m for m in tar.getmembers()
                          if m.name.endswith("/sing-box"))
            member.name = "sing-box"
            tar.extract(member, os.path.dirname(path))
        os.chmod(path, 0o755)
        print("sing-box 下好了", flush=True)
        return True
    except Exception as e:
        print(f"sing-box 下载失败，hysteria2/tuic/anytls 本次不测: {e}",
              flush=True)
        return False


def test_alive(nodes):
    """返回 [(延迟ms, 节点), ...] 按延迟排好；
    测速环节出问题或全灭时返回 None（调用方保留全部）。"""
    if not nodes:
        return []
    try:
        sys.path.insert(0, HERE)
        if not ensure_xray():
            return None
        ensure_singbox()
        from test_nodes import filter_alive
        print(f"共 {len(nodes)} 个，开始真测速…", flush=True)
        alive = filter_alive(nodes)
        print(f"测速结果: {len(alive)}/{len(nodes)} 个能用", flush=True)
        if not alive:
            print("警告: 测速 0 个能用（可能是测速环境问题），保留全部不清空",
                  flush=True)
            return None
        return alive
    except Exception as e:
        print(f"测速失败，本次只收集不测速: {e}", flush=True)
        return None


# ---------- 输出 ----------

def write_subscription(out_dir, nodes):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "nodes.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(nodes) + ("\n" if nodes else ""))
    b64 = base64.b64encode("\n".join(nodes).encode("utf-8")).decode()
    with open(os.path.join(out_dir, "all"), "w", encoding="utf-8") as f:
        f.write(b64)
    try:
        sys.path.insert(0, HERE)
        from to_clash import convert_lines
        n = convert_lines(nodes, os.path.join(out_dir, "clash.yaml"))
        print(f"已生成 {os.path.join(out_dir, 'clash.yaml')}: {n} 个节点",
              flush=True)
    except Exception as e:
        print(f"生成 clash.yaml 失败（{out_dir}）: {e}", flush=True)


def write_readme(now, public_count, tested_note):
    def repo_name(u):
        parts = urllib.parse.urlparse(u).path.strip("/").split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else u
    sources_md = "\n".join(f"- {repo_name(u)}" for u in PUBLIC_SOURCES)
    with open(os.path.join(HERE, "README.md"), "w", encoding="utf-8") as f:
        f.write(f"""# 每天免费节点

只收集公开来源的免费节点，每 6 小时自动更新。不租服务器，不自己搭节点，零成本。
每个节点都真实测过（vless/vmess/ss/trojan 用 Xray，hysteria2/tuic/anytls
用 sing-box），能出网才留下来，按延迟从快到慢排，太慢的和同一服务器
过多的会被筛掉。

更新时间: {now}
节点数量: {public_count} 个
{tested_note}

## 订阅链接怎么用

把仓库里的 `all` 文件地址，复制到 v2ray / Shadowrocket / v2rayN 里导入订阅就行。
GitHub 地址格式是:

`https://raw.githubusercontent.com/你的用户名/你的仓库名/main/all`

导入后在客户端里测速，挑延迟低、不是 -1 的用，-1 的就是死了，换下一个。

## 公开来源

{sources_md}

## 不公开来源（自己的订阅）

脚本也支持把你自己的订阅和公开节点一起抓、一起测速，合并成一份自己用。
订阅链接不要写进代码：本地运行时放 `private_sources.txt`（一行一个），
GitHub Actions 里放仓库 Secret `PRIVATE_NODE_SOURCES`。
私有和合并结果只写到本地 `private/`、`combined/`，已被 .gitignore 忽略，
不会提交到这个公开仓库。详见 collect.py 开头的说明。

## 注意

免费节点不稳定，随时会失效，不要用来登录网银、支付、重要账号。
只适合临时用。想长期稳定用，还是得自己有线路。
""")


# ---------- 主流程 ----------

def main():
    parser = argparse.ArgumentParser(description="公开+私有节点一起抓")
    parser.add_argument("--no-test", action="store_true", help="不测速")
    parser.add_argument("--public-only", action="store_true", help="只抓公开")
    parser.add_argument("--private-only", action="store_true", help="只抓私有")
    args = parser.parse_args()

    public_nodes, private_nodes = [], []
    if not args.private_only:
        extra = split_sources(os.environ.get("PUBLIC_NODE_SOURCES", ""))
        public_nodes, logs = collect(PUBLIC_SOURCES + extra, "公开")
        print("\n".join(logs), flush=True)
        print(f"公开来源去重后: {len(public_nodes)} 个", flush=True)
    if not args.public_only:
        sources = private_sources()
        if sources:
            private_nodes, logs = collect(sources, "私有", redact=True)
            print("\n".join(logs), flush=True)
        direct = extract_nodes(os.environ.get("PRIVATE_NODE_LINES", ""))
        if direct:
            private_nodes = dedupe(private_nodes + direct)
            print(f"环境变量直贴节点: {len(direct)} 个", flush=True)
        if sources or direct:
            print(f"私有来源去重后: {len(private_nodes)} 个", flush=True)
        else:
            print("没有配置私有来源（PRIVATE_NODE_SOURCES / "
                  "private_sources.txt），本次只抓公开", flush=True)

    # 私有节点绝不进公开输出：哪怕同一个节点也在公开来源里出现，
    # 也从公开那份里剔掉，避免把你的订阅节点公开出去。
    private_keys = {n.split("#", 1)[0] for n in private_nodes}
    before = len(public_nodes)
    public_nodes = [n for n in public_nodes
                    if n.split("#", 1)[0] not in private_keys]
    if before != len(public_nodes):
        print(f"公开输出剔除了 {before - len(public_nodes)} 个与私有重合的节点",
              flush=True)

    combined = dedupe(private_nodes + public_nodes)
    # 预筛：地址不合法/指向内网的先丢掉，不浪费测速时间
    valid = [n for n in combined if valid_node(n)]
    if len(valid) != len(combined):
        print(f"预筛丢掉 {len(combined) - len(valid)} 个地址不合法的节点",
              flush=True)
    combined = valid
    public_nodes = [n for n in public_nodes if valid_node(n)]
    private_nodes = [n for n in private_nodes if valid_node(n)]
    if not combined:
        print("一个节点都没抓到，不覆盖已有输出", flush=True)
        return 1
    if len(combined) > MAX_TEST_CANDIDATES:
        print(f"候选 {len(combined)} 个超过测速上限 {MAX_TEST_CANDIDATES}，"
              f"按来源质量顺序只测前 {MAX_TEST_CANDIDATES} 个", flush=True)
        combined = combined[:MAX_TEST_CANDIDATES]

    # 公开+私有合并后只测一遍速，再按来源拆回去，顺序都是延迟从快到慢
    tested_note = "本次未测速。"
    alive = None if args.no_test else test_alive(combined)
    if alive is not None:
        alive_count = len(alive)
        alive = post_filter(alive)
        print(f"筛选后保留 {len(alive)} 个（延迟<={MAX_LATENCY_MS}ms、"
              f"每服务器<={MAX_PER_HOST} 个、最多 {MAX_OUTPUT_NODES} 个）",
              flush=True)
        public_out = [n for _, n in alive
                      if n.split("#", 1)[0] not in private_keys]
        private_out = [n for _, n in alive
                       if n.split("#", 1)[0] in private_keys]
        combined_out = [n for _, n in alive]
        tested_note = (f"共抓到 {len(combined)} 个候选，真测速后 {alive_count} 个"
                       f"能用，再按延迟/每服务器数量筛选，只留最快的 "
                       f"{len(alive)} 个。（README 只统计公开那份）")
        # 某一类全灭时保留该类全部，避免把订阅清空误伤
        if public_nodes and not public_out:
            public_out = public_nodes
        if private_nodes and not private_out:
            private_out = private_nodes
    else:
        public_out, private_out, combined_out = (
            public_nodes, private_nodes, combined)
        if not args.no_test:
            tested_note = "本次测速没跑成或 0 个能用，先保留全部，下次再测。"

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if not args.private_only and public_out:
        write_subscription(HERE, public_out)
        write_readme(now, len(public_out), tested_note)
        print(f"公开输出: {len(public_out)} 个 -> nodes.txt / all / clash.yaml",
              flush=True)
    if private_out:
        write_subscription(os.path.join(HERE, "private"), private_out)
        print(f"私有输出: {len(private_out)} 个 -> private/（不提交）",
              flush=True)
    if private_out and not args.private_only and not args.public_only:
        write_subscription(os.path.join(HERE, "combined"), combined_out)
        print(f"合并输出: {len(combined_out)} 个 -> combined/（不提交，自己订阅这份）",
              flush=True)
    print(f"更新时间: {now}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
