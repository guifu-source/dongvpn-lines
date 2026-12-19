# dongVPN 线路

免费公开节点聚合 + 云端验活后的 sing-box 订阅，dongVPN 默认拉取。
GitHub Actions 每 6 小时拉五源（节点雷达、ripaojiedian、ermaozi、free-nodes、peasoft），
去重、剔内网地址和弱加密，TCP 真连 + TLS 握手验活，按地区配额和协议优先级截 150 TCP + 30 UDP。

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
- 每节点带 `_source`、`_region`、`_latency_ms`、`_score`、`_probe` 字段，
  app 解析时剥掉 `_` 开头字段再喂 sing-box 内核。UDP 节点（HY2/TUIC）无法 TCP 验活，
  `_latency_ms` 为 -1、`_probe` 为 `udp-unverified`，靠 app 内实测。
