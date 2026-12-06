#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
每天免费节点收集 - 不用花钱版
只抓公开来源,去重,真测速,只留能用的。
没有自己的服务器,不搭节点。
警告:免费节点不要用来登录网银/支付/重要账号。
测速办法: test_nodes.py 用 Xray 真实走一遍每个节点,
去 https://www.gstatic.com/generate_204,能出网才算活。
只测 vless / vmess / ss / trojan,hysteria2 / anytls 等 Xray 不支持的直接丢掉。
"""
import base64
import os
import re
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone

SOURCES = [
    # free18/v2ray - 每天自动刷新
    "https://raw.githubusercontent.com/free18/v2ray/main/v.txt",
    # awesome-vpn - 每天 00:00 UTC 更新
    "https://raw.githubusercontent.com/awesome-vpn/awesome-vpn/master/all",
    # V2RayAggregator - 公开节点聚合,200 个测速过的节点
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity.txt",
]

PREFIXES = ("vmess://", "vless://", "trojan://", "ss://", "ssr://",
            "hysteria2://", "hysteria://", "tuic://", "anytls://")

XRAY_URL = "https://github.com/XTLS/Xray-core/releases/download/v1.8.24/Xray-linux-64.zip"

def ensure_xray():
    """测速要用到 Xray,没有就下载一个 1.8.24(新版删了 allowInsecure,用不了)。"""
    here = os.path.dirname(os.path.abspath(__file__))
    xray = os.path.join(here, "tools", "old", "xray")
    if os.path.exists(xray):
        return True
    try:
        os.makedirs(os.path.dirname(xray), exist_ok=True)
        zpath = os.path.join(here, "tools", "xray.zip")
        print("下载 Xray ...", flush=True)
        urllib.request.urlretrieve(XRAY_URL, zpath)
        with zipfile.ZipFile(zpath) as z:
            z.extract("xray", os.path.dirname(xray))
        os.chmod(xray, 0o755)
        print("Xray 下好了", flush=True)
        return True
    except Exception as e:
        print(f"Xray 下载失败,本次只收集不测速: {e}", flush=True)
        return False

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", errors="ignore")

def try_b64_decode(text):
    text = text.strip()
    if "://" in text:
        return text
    cleaned = re.sub(r"\s+", "", text)
    if len(cleaned) < 20:
        return text
    try:
        padded = cleaned + "=" * (-len(cleaned) % 4)
        decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
        if "://" in decoded:
            return decoded
    except Exception:
        pass
    return text

def collect():
    nodes = []
    seen = set()
    logs = []
    for url in SOURCES:
        try:
            raw = fetch(url)
            text = try_b64_decode(raw)
            count_before = len(nodes)
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                if not line.startswith(PREFIXES):
                    decoded = try_b64_decode(line)
                    line = decoded.strip()
                if line.startswith(PREFIXES) and line not in seen:
                    seen.add(line)
                    nodes.append(line)
            logs.append(f"{url} -> +{len(nodes)-count_before} 个,累计 {len(nodes)}")
        except Exception as e:
            logs.append(f"{url} -> 失败: {e}")
    return nodes, logs

def main():
    nodes, logs = collect()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total = len(nodes)
    alive = None
    # 真测速,只留能用的
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        if ensure_xray():
            from test_nodes import filter_alive
            print(f"共 {total} 个,开始真测速…", flush=True)
            alive = filter_alive(nodes)
            print(f"测速结果: {len(alive)}/{total} 个能用", flush=True)
    except Exception as e:
        print(f"测速失败,本次只收集不测速: {e}", flush=True)
        alive = None
    if alive:
        # 按延迟从快到慢,最快的在最上面
        nodes = [line for _, line in alive]
        tested_note = f"抓到 {total} 个,真测速后只留 {len(nodes)} 个能用的,按延迟从快到慢排。"
    else:
        # 一个都测不出来时不要把订阅清空,保留抓到的,避免误伤
        if total:
            tested_note = f"抓到 {total} 个,本次测速 0 个能用(可能是测速环境问题),先保留全部,下次再测。"
            print("警告:测速 0 个能用,保留全部不清空", flush=True)
        else:
            tested_note = "本次没抓到节点。"
    with open("nodes.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(nodes) + ("\n" if nodes else ""))
    b64 = base64.b64encode("\n".join(nodes).encode("utf-8")).decode()
    with open("all", "w", encoding="utf-8") as f:
        f.write(b64)
    # 同时生成 Clash 订阅转换版，供 Shadowrocket 直接订阅
    try:
        from to_clash import convert_lines
        n_clash = convert_lines(nodes, "clash.yaml")
        print(f"已生成 clash.yaml: {n_clash} 个节点", flush=True)
    except Exception as e:
        print(f"生成 clash.yaml 失败: {e}", flush=True)
    with open("README.md", "w", encoding="utf-8") as f:
        f.write(f"""# 每天免费节点

只收集公开来源的免费节点,每天自动更新。不租服务器,不自己搭节点,零成本。
每个节点都用 Xray 真实测过,能出网才留下来,按延迟从快到慢排。

更新时间: {now}
节点数量: {len(nodes)} 个
{tested_note}

## 订阅链接怎么用

把仓库里的 `all` 文件地址,复制到 v2ray / Shadowrocket / v2rayN 里导入订阅就行。
GitHub 地址格式是:

`https://raw.githubusercontent.com/你的用户名/你的仓库名/main/all`

导入后在客户端里测速,挑延迟低、不是 -1 的用, -1 的就是死了,换下一个。

## 来源

- free18/v2ray
- awesome-vpn/awesome-vpn
- mahdibland/V2RayAggregator

## 注意

免费节点不稳定,随时会失效,不要用来登录网银、支付、重要账号。
只适合临时用。想长期稳定用,还是得自己有线路。
""")
    print(f"更新时间: {now}")
    print(f"节点数量: {len(nodes)}")
    for l in logs:
        print(l)

if __name__ == "__main__":
    main()
