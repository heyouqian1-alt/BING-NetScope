# 版本记录

## 1.1.1 · 2026-12-14

- **多出口防抖与退避**：`Monitor` 新增同网多出口池识别与连续 `CHANGED` 指数退避（30s → 60s → … → 600s），消除负载均衡双出口引起的 21s 高频重扫与 Google 验证码触发；轻量心跳单次异常不再清空缓存，连续 2 次失败才切入 `OFFLINE`。
- **直连与 IPv6 优化**：纯国内直连模式下跳过 `policies`/`gemini` 二次 12s 重试，直连稳态 TTL 放宽至 900s；新增 `ipv6` 失败 900s 冷却缓存。
- **有效探测提升**：`Claude` 允许同域 1 跳安全重定向并解析最终页面状态；下线纯 HTTP 下无效的 `Google Search` 请求（保留 Edge 模式下的 Search 检测）。
- **数据库与性能**：`History` 启用 SQLite `WAL` 模式、时间索引及 `max_rows=2000` 自动裁剪；默认心跳间隔调整为 10s，并对 `openweb_listener` 增加 30s 连接检查缓存。

## 1.1.0 · 2026-12-13

- 显示 Zoog 请求接口、参考路由、混合接口与已确认监听的 Astrill OpenWeb。在「路径详情」新增逐站、逐应用观测。
- 网页检测 9 秒首轮，瞬时传输错误最多重试一次，第二轮 12 秒。修复收到 200 后正文中断也显示 WEB_OK 的问题。区分超时、未启用、重定向及地区未提取。
- 历史新增单条人工标签，兼容 V1.0 记录。CLI 和导出新增路径与对照字段。

## 1.0.0 · 2026-12-13

- 首次发布 Windows HUD、托盘、CLI、SQLite、按 IP 和日期对比、CSV 与 JSON。
- 增加 Google 条款多码容错、搜索证据、Gemini 和 Claude 网页状态。加入真实 Edge、可选 DNS 与 STUN。
- 增加静态系统代理、自定义路径、首尾复核、网络变化监控和混合结果隔离。
- 增加主面板与托盘联动 ON/OFF，手动模式可逐个测试节点。条款显示 CN、非 CN 或 UNKNOWN。
- 首轮测试后修复 SQLite 句柄、拒绝握手的连接释放、切回原 IP 后缓存失效、托盘信号同步和增量打包校验问题。

已知限制及各项实测状态见 TEST_REPORT.md。

## 2026-12-16 开源发布

- 首次开源发布到 GitHub: https://github.com/heyouqian1-alt/BING-NetScope (public, MIT License)
- 发布范围: 源码 core/detectors/ui/database/tests + 文档; 构建产物 dist/、工作目录 work/、运行数据库与报告均不入库 (.gitignore)
- 本地提交 2a5fa5e -> origin/main
