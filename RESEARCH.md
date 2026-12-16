# BING NetScope 技术调查 · 2026-12-13

先读源码和接口文档，再在本机对照指定路径和直连，最后选择信号。下列提交为调查时的树版本短号。没有把第三方项目源码或评分表编进程序。运行复用 HTTPX、PyCountry、dnspython、psutil、Playwright、PySide6 等现成库。

## 逐项源码复核

| 来源 | 实际读到的行为 | 本项目决策 |
|---|---|---|
| [subs-check-pro v3.6.3 · google_loc.go](https://github.com/sinspired/subs-check-pro/blob/v3.6.3/check/platform/google_loc.go) 与 [gemini.go](https://github.com/sinspired/subs-check-pro/blob/v3.6.3/check/platform/gemini.go) | Go 条款函数按逗号字段和 200 找首个三字码，读取上限 512 KiB。Gemini 另有嵌套数组、实验开关与验证路径。上游根许可证 GPLv3。 | 只借鉴观察思路，独立实现全量匹配、ISO 校验、冲突隔离、限长及验证页识别。实测条款页约 598 KB，读取上限 2.2 MB。Gemini 单列页面代码，不用实验位推断账号。 |
| [stormzhang/ipcheck · cli.py](https://github.com/stormzhang/ipcheck/blob/50018243a5/src/ipcheck/cli.py) · Apache 2.0 | 区分公网地址、IPv6、DNS 和第三方滥用库，有明文 HTTP 地址源和自身分级。 | 选 HTTPS 和同路径自查询，拒绝失败时换网络。无依据时不评分。 |
| [imnotcnuser · network.ts](https://github.com/lopleec/imnotcnuser/blob/8e9a15abb7/src/checks/network.ts) · MIT | 独立检查代理、IP 数据和 Gemini 地区限制文案，适配多个 JSON 字段。 | 仅识别可见的明确限制提示，不把返回 200 当准入证明。 |
| [Claude-IPCheck-Toolkit · ClaudeIpCheck.ps1](https://github.com/Rain3Dmetrology/Claude-IPCheck-Toolkit/blob/1527a78f1f/ClaudeIpCheck.ps1) · MIT | 查询 ip-api、IPinfo，识别数据中心，包含调整 IPv6、时间和 DNS 的修复逻辑。 | 使用只读观测，保留供应商类型与缓存标记，不运行修复脚本。 |
| [ipure-skills · 实际技能定义](https://github.com/minner-fun/ipure-skills/blob/4137d0851d/skills/ip-purity-check-zh/SKILL.md) · MIT | 仓库是调用说明，含可执行查询示例，无后端评分源码。省略 IP 可查请求出口。需要验证时会拒绝匿名查询。 | 结合[接口说明](https://ipure.dev/docs/api)实测 JSON。只保存地区、注册、ASN、类型、标志、历史滥用、名单及分值字段。不上报用户资料，不处理验证挑战。 |
| [astrill-cli-skill · astrill_cli.py](https://github.com/ruonanzh/astrill-cli-skill/blob/539f3a5d38/astrill_cli.py) · 未找到根许可证 | 使用窗口定位、像素判定与模拟点击，另查公网 IP。 | 仅研究思路。没有复制或调用自动化代码，不读写 VPN 界面。用指定代理和出口证据判别路径。 |
| [QIM 公开页面](https://signals.qimake.com/zh/) 及 [浏览器脚本](https://signals.qimake.com/_astro/Detector.astro_astro_type_script_index_0_lang.B5OWqIlW.js) · 未确认许可 | 客户端使用 Intl、navigator.languages、RTCPeerConnection 和同源查询，服务端算法不可见。 | 独立编写真实 Edge 探测，STUN 主动选择。无字体探测、不据语言推测身份、不仿制分数。 |

## 可靠性与交叉验证

- [Google 条款入口](https://policies.google.com/terms?hl=en-US) 是非公开页面字段。原始三字码和所匹配的小片段可追溯。仅允许 HTTP 200、单一有效 ISO 码且无挑战。页面模板可随时改变。测试仅确认本机当前路径。
- [Google Search 位置说明](https://support.google.com/websearch/answer/179386?hl=en)列出 IP、设备位置与历史等因素。只采集英文 Search 页脚明确国家名，挑战或重定向不猜测。Google [异常流量提示](https://support.google.com/websearch/answer/86640?hl=en)单列。Edge 只在可见文字明确标注 IP 时提取，不提交表单。Cloudflare 的出口只证明访问该站时的出口。
- [Gemini 网页覆盖范围](https://support.google.com/gemini/answer/13575153?hl=en)与 [Claude 地区说明](https://support.claude.com/en/articles/8461763-where-can-i-access-claude)可作人工参考。未使用账号、API Key 或实际模型推理，不从条款地区、HTTP 状态或公开支持名单推断内部资格。
- [Cloudflare trace](https://www.cloudflare.com/cdn-cgi/trace) 的 ip、loc 与 [ipify](https://www.ipify.org/) 分家族互验。IPinfo、[IP.SB](https://ip.sb/api/) 和 IPure 分别自查。先核对返回 IP，再用于冲突判断。loc 是供应商区域标签，注册地、节点物理位置、ASN 注册国可不同。未接本地 MaxMind 库。没有可靠分类就保留未知，不能用「未检测到机房」反推住宅。
- 本机 [ipapi.is](https://ipapi.is/developers.html) 匿名请求返回 429，未纳入日常链路。另试 ipwho.is、proxycheck.io 和 StopForumSpam，后两者测试时查询的是代理自身公网 IP。常规检测采用 IPure 自查询以减少额外传递和请求数。IPure 的 stale=true 会显式提示，供应商内部算法无法复核。
- [Windows 静态代理与 WinHTTP 的差异](https://learn.microsoft.com/en-us/windows/win32/winhttp/setting-wininet-proxy-configurations-in-winhttp)及 [GetBestInterface](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getbestinterface) 支持分开观察代理与三层路由。系统接口不保证每个域名都走同一条路。TUN 以接口、路由与出口变化为证，VPN 进程存在不能证明已连接。路由器透明代理通常不能仅靠 Windows 确认。
- [Playwright Edge](https://playwright.dev/python/docs/browsers) 和 [ICE 地址隐私](https://developer.mozilla.org/en-US/docs/Web/API/RTCIceCandidate/address)指向真实浏览器观测。只保留公网 srflx 地址，未采集内网 ICE 清单。不同出口提示可能存在分流，不能证明网站已经收集。DNS TXT 读到的是递归解析器外显地址，受缓存和转发影响，不能代表浏览器加密 DNS、代理远端解析或具体应用的实际查询路径。

## 选择依据

Windows 本机可用 Python 3.13、Edge 及 PySide6。选择 Python 3.13.14 兼容版本、Qt Essentials 和 Playwright 的系统 Edge 通道，避免重复安装完整浏览器。网络任务在工作线程里的 asyncio 运行。独立目录分发保证 Qt 动态库和 Node 驱动可单独替换。无后台服务器、云端存储或 GPU 推理需求。
