# BING NetScope V1.1 工程说明

## V1.1 增量

core/paths.py 通过 HTTPX 的 TCP 连接事件把源地址对应到本机接口，只记录接口别名。应用代理只观察第一跳。ui/routes.py 分栏展示请求、回显地址、程序连接计数。人工标签 test_label 由 SQLite 的 json_set 按 record_id 单条更新。原始证据不变。旧版记录保留原状态，不用新推断覆盖旧样本。policy_class 为 CN、NON_CN 或 UNKNOWN。公开出口无法按站点可靠观测时保持 UNKNOWN。

## 数据流

`desktop.py → ui/hud.py → Task(QThread) → core/scheduler.scan → database/history.py`。CLI 的 `main.py` 复用 scan 并输出 JSON。Qt 主线程仅处理事件、界面与本机历史操作。网络工作线程在独立 asyncio 循环里并发请求。界面一次只允许一轮任务。外部 Agent 可以启动独立 CLI，不共享 GUI 频率限制。

| 组件 | 责任 |
|---|---|
| core/network.py | 只读 HKCU 静态代理。禁用 HTTPX 环境变量继承和自动跳转。校验证书、路径和公网地址，限制超时及正文长度。握手失败关闭尚未分配的连接。 |
| core/local.py | IP Helper 获取去往 1.1.1.1 的最佳 IPv4 接口，不为这项查询发包。psutil 采集启用接口、地址摘要、指定客户端的连接计数和指向静态代理的数量。 |
| detectors/google_geo.py、services.py | Policies 多码处理、Search 页脚、异常提示、Gemini 页面数组、Claude 网页 TLS 和 HTTP。 |
| detectors/geoip.py | IPinfo、IP.SB、IPure 白名单提取。对照每个响应内的公网地址，避免串用 ASN、信誉及分类。 |
| detectors/browser.py | 临时 Edge 内并发打开条款、Search、Cloudflare，读取语言和用户主动选择的 ICE。浏览器不接管既有配置。 |
| core/scheduler.py | 将首尾 IP、接口与系统代理快照并入单轮证据。主 IP 归属成立后才给出汇总。 |
| core/monitor.py、ui/hud.py | 计时、缓存、开关、暂停、托盘和异步结果。手动触发全检的最小起始间隔为 5 秒。 |
| database/history.py、ui/views.py | runs 表存时间、主 IP、v4、v6 及完整 JSON，按 ID 倒序。参数化过滤，事务结束立即关连接。CSV 防公式前缀，JSON 无 BOM。 |

## 判别与调度

1. 在首个并行批次请求 Cloudflare、ipify、Google、Claude、IP 情报和可选浏览器，静态代理按轮固定。末尾另起连接复核 Cloudflare。未取得首次 IP 可重试一次，重试恢复的一轮仍隔离，避免把此前取得的网页归给恢复后的 IP。主出口缺失为 UNVERIFIED，变化为 CHANGED。两者的原始证据留在 evidence，汇总地址、地区和服务字段归 UNKNOWN。
2. 首尾一致时 state 为 STABLE。相同家族 ipify 独立吻合，出口置信度为 MEDIUM，其余为 LOW。此分级不衡量国家码或服务账号的正确率。分站点路由、短时间 A→B→A 或中途替换接口再恢复仍可能漏检。独立来源不同时保留冲突，Cloudflare 头尾不是全网同路的证明。
3. 监控以网络快照和出口为缓存键。默认每 5 秒复核，忙时跳过。相同路径完整结果在内存保留 15 分钟，Policies 未知时 2 分钟。变化后失效，自动全检结束后最短间隔 15 秒，无法确认出口时 60 秒。Google、Claude 不参与轻量轮询。开关关闭后取消定时和待执行任务，正在运行的检测允许结束。开启或手动检测直接走新一轮。选项仅保留在当前会话。
4. Google 各端点中任一明确 CN 使 level 为 CN。否则有警示为 WARN，无警示且条款与公共地区一致为 MATCH，其余为 UNKNOWN。主标题和托盘只显示条款地区。黄色提示包括地区冲突、验证、机房、缓存、历史滥用、出口不一致和可达性异常。提示不累计分值。绿色代表对应观测一致或握手成功，未检测不会视为通过。
5. IPure 的 purity 原样显示，不实施本地百分制。第三方权重不透明，stale 表示历史数据。无可用记录为 UNKNOWN。服务状态 WEB_OK、REDIRECT、CHALLENGE、HTTP_数字、REGION_NOTICE 分别描述本次网页行为。账号资格一律 UNKNOWN。IPv4 和 IPv6 同时有可核对地区才输出 GEO_MATCH 或 GEO_DIFF，不能据此证明流量没有泄漏。

## 网络与数据边界

常规请求发往 www.cloudflare.com、api.ipify.org、api6.ipify.org、ipinfo.io、api.ip.sb、ipure.dev、policies.google.com、www.google.com、gemini.google.com、claude.ai。IPinfo 可能收到本次测得的公网地址用于双栈地区核对。主动 DNS 请求 o-o.myaddr.l.google.com 的 TXT，主动 STUN 联系 stun.l.google.com:19302。浏览器正常加载页面及其依赖，可能跟随页面重定向。操作系统和浏览器自身的网络行为不受工具全面控制。

外部服务能看到请求源及常规协议元数据。没有上传数据库、客户端列表、检测报告或个人登录资料的功能。HTTP 只留下选定字段、状态、摘要和有限匹配证据。哈希基于解压后的响应体。没有保存整页 HTML、Cookie、跳转参数、账号或密钥。活动接口别名、DNS、公网地址、语言等仍属隐私，报告和 work 内部实测资料仅保存在本机。程序不设自启动、不修改代理、VPN、路由与防火墙。

## 运维

遇到解析变化，先查 evidence 中的 HTTP、TLS、size、matches、fields 和 challenge。保持未知，使用脱敏片段新增回归用例后再调整提取器。构建指定独立 work 子目录，关闭已有 EXE 再打包。测试阶段用 PyInstaller 归档读取器核对最终代码。程序未签名，仅本机验证。
