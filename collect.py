#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
每天免费节点收集 - 不用花钱版
只抓公开来源,去重,输出订阅文件。没有自己的服务器,不搭节点。
来源都是公开的开源项目,每天由 GitHub Actions 免费定时跑。
警告:免费节点不要用来登录网银/支付/重要账号。
"""
import base64
import re
import urllib.request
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

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", errors="ignore")

def try_b64_decode(text):
    text = text.strip()
    # 去掉空白后,如果全是 base64 字符且没有 ://,试着解码
    if "://" in text:
        return text
    cleaned = re.sub(r"\s+", "", text)
    if len(cleaned) < 20:
        return text
    try:
        # 补 =
        padded = cleaned + "=" * (-len(cleaned) % 4)
        decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
        # 解出来要像节点链接才算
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
            # 有些文件是 base64 整体,有些是每行一个链接,有些是每行一个 base64
            count_before = len(nodes)
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                # 每行也可能是 base64 编码的单个节点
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
    # 1. 明文列表
    with open("nodes.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(nodes) + ("\n" if nodes else ""))
    # 2. 通用订阅 base64, v2ray / Shadowrocket 可直接导入
    b64 = base64.b64encode("\n".join(nodes).encode("utf-8")).decode()
    with open("all", "w", encoding="utf-8") as f:
        f.write(b64)
    # 3. 简单说明
    with open("README.md", "w", encoding="utf-8") as f:
        f.write(f"""# 每天免费节点

只收集公开来源的免费节点,每天自动更新。不租服务器,不自己搭节点,零成本。

更新时间: {now}
节点数量: {len(nodes)} 个

## 订阅链接怎么用

把仓库里的 `all` 文件地址,复制到 v2ray / Shadowrocket / v2rayN 里导入订阅就行。
GitHub 地址格式是:

`https://raw.githubusercontent.com/你的用户名/你的仓库名/main/all`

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
