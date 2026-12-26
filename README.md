# 每天免费节点

只收集公开来源的免费节点，每 6 小时自动更新。不租服务器，不自己搭节点，零成本。
每个节点都真实测过（vless/vmess/ss/trojan 用 Xray，hysteria2/tuic/anytls
用 sing-box），能出网才留下来，按延迟从快到慢排，太慢的和同一服务器
过多的会被筛掉。

更新时间: 2026-12-26 12:19 UTC
节点数量: 400 个
共抓到 1800 个候选，真测速后 1577 个能用，再按延迟/每服务器数量筛选，只留最快的 400 个。（README 只统计公开那份）

## 订阅链接怎么用

把仓库里的 `all` 文件地址，复制到 v2ray / Shadowrocket / v2rayN 里导入订阅就行。
GitHub 地址格式是:

`https://raw.githubusercontent.com/你的用户名/你的仓库名/main/all`

导入后在客户端里测速，挑延迟低、不是 -1 的用，-1 的就是死了，换下一个。

## 公开来源

- thejohnbernard/danhiil
- Pawdroid/Free-servers
- ermaozi/get_subscribe
- free18/v2ray
- peasoft/NoMoreWalls
- NiREvil/vless
- mahdibland/V2RayAggregator
- awesome-vpn/awesome-vpn

## 不公开来源（自己的订阅）

脚本也支持把你自己的订阅和公开节点一起抓、一起测速，合并成一份自己用。
订阅链接不要写进代码：本地运行时放 `private_sources.txt`（一行一个），
GitHub Actions 里放仓库 Secret `PRIVATE_NODE_SOURCES`。
私有和合并结果只写到本地 `private/`、`combined/`，已被 .gitignore 忽略，
不会提交到这个公开仓库。详见 collect.py 开头的说明。

## 注意

免费节点不稳定，随时会失效，不要用来登录网银、支付、重要账号。
只适合临时用。想长期稳定用，还是得自己有线路。
