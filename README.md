# dongVPN 线路

免费公开节点聚合 + 云端验活后的 sing-box 订阅，dongVPN 默认拉取。
GitHub Actions 每 6 小时拉五源（节点雷达、ripaojiedian、ermaozi、free-nodes、peasoft），
去重、剔内网地址和弱加密、剔截断 ws 路径，TCP 真连 + TLS 握手初筛后放大候选（450 TCP + 90 UDP），
再用官方 sing-box 1.12.22 真握手验活（Clash API delay 经确切出站拨 1.1.1.1，只留 delay>0，
失败重试一次；坏配置节点二分隔离剔除），最后按地区配额和协议优先级截 150 TCP + 30 UDP。
真握手验通不足 30 条或 sing-box 缺失时保留旧 lines.json，不发布只有入口活的节点。

## 订阅

- 主订阅：https://raw.githubusercontent.com/guifu-source/dongvpn-lines/main/lines.json
- 镜像一：https://cdn.jsdelivr.net/gh/guifu-source/dongvpn-lines@main/lines.json
- 镜像二：https://fastly.jsdelivr.net/gh/guifu-source/dongvpn-lines@main/lines.json
- 元信息：https://raw.githubusercontent.com/guifu-source/dongvpn-lines/main/lines.meta.json

## 说明与风险

- 验活在 GitHub Actions 境外 runner 上做，只代表境外可达，不保证国内能连；
  app 内必须本地复测、出口自检，失效自动换线，拉不到订阅时回退本地五源聚合。
- 节点全是免费公开节点，来源不可信：别登银行、邮箱等重要账号，别传敏感信息。
- 节点失效快、整批同源失效常见；本仓也可能被举报下架，app 不能单点依赖本订阅。
- 每节点带 `_source`、`_region`、`_latency_ms`、`_handshake_ms`、`_score`、`_probe` 字段，
  app 解析时剥掉 `_` 开头字段再喂 sing-box 内核。`_probe` 为 `sing-box-delay`，
  `_latency_ms` 即真握手 delay；UDP 节点（HY2/TUIC）同样经真握手验活才入选。
