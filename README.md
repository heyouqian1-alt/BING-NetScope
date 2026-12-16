# BING NetScope V1.1

Windows 本地出口与 Google 地区诊断工具。源码仓库见 [heyouqian1-alt/BING-NetScope](https://github.com/heyouqian1-alt/BING-NetScope)，克隆后项目根目录即仓库目录。免管理员权限，双击桌面 **BING NetScope**，或直接运行 `dist\BINGNetScope\BINGNetScope.exe`，保留同目录的 `_internal`。发行包可到 Releases 下载。使用独立 Edge 探测时需要已安装的 Microsoft Edge。

![主界面：出口 JP、Google 地区与公共 GeoIP 一致](assets/ui/dashboard-jp.png)

> 界面截图使用演示数据生成（出口地址取文档保留段 `203.0.113.0/24` 等），不是任何人的真实检测记录。生成方式见 `work/demo_data.py` 与 `work/shots.py`。

| 主界面：出口显示 CN 的冲突态 | 历史记录：按出口比较地区变化 |
|---|---|
| ![主界面冲突态](assets/ui/dashboard-cn.png) | ![历史记录窗口](assets/ui/history.png) |

## Zoog 全局与分流

1. 未开启 Windows 静态代理时选 system。若仍保留 Astrill 的系统代理，但只想看系统路由，选 direct。direct 跳过应用代理，是否走 Zoog 由实际路由和 Zoog 分流规则决定。
2. 点击「路径详情」分别核对 Cloudflare、Google 条款、Search、Gemini、Claude 的本机出站接口和下方应用连接快照。若走 HTTP 代理，Loopback 表示连接本地代理。各应用远端公网地址只在有对应回显时记录。
3. 「Zoog · 隧道」代表观测到 NetScope 请求套接字使用了 Zoog 接口。「混合接口」代表同轮看到了不同出站接口。「参考路由」只有系统路由线索。三者都不能证明所有应用均使用全局 VPN。按应用分流时留意 BINGNetScope.exe、msedge.exe、ChatGPT.exe 和 codex.exe 可能走不同路径。
4. 默认每 5 秒复核出口。仅拆分某个域名或程序的路由时，主出口可能不变，可点「立即检测」。Google 条款、搜索、Gemini、Claude 首轮超时 9 秒，符合条件的传输失败会在同路径重试一次，第二轮上限 12 秒。收到 200 后正文超时仍为未知。超时、验证页、未启用各自显示。

## 三类节点怎么测

1. 打开「代理设置」。若要固定 Astrill OpenWeb，选 `http://127.0.0.1:3213`。默认 `system` 读取当前用户的 Windows 静态 HTTPS 代理。应用设置会立即发起一次完整检测。本次会话内生效。
2. 要逐个做盲测，点左下「自动监控 ON」切到 OFF。托盘右键也可切换。OFF 保留最后一轮和历史，停止计时与排队任务，已经发出的请求自然结束。「立即检测」仍可用。重新打开 ON 马上复测，默认每 5 秒轻量复核一次。重新启动程序默认 ON。
3. 在自己的 VPN 软件里切换节点，等连接稳定后点「立即检测」。先看时间与出口地址，等右上角结束「临时结果」再记录。`STABLE` 仅表示首尾主出口与所观测接口一致。`CHANGED` 或 `UNVERIFIED` 的记录不用于给节点分类。
4. 在「历史记录」选择一行，点击「标注本轮」写下已标记、未标记或未知。只改变这条记录的人工标签。每个节点记下出口、Policies、Search、GeoIP 及时间。同一 IP 可跨日期复测。不同节点可能共用一个 IP，程序不会读取 VPN 节点名称。
5. 「历史记录」可按 IP、日期前缀检索。选中一行点「同 IP 对比」，对照当前与较早结果。双击查看证据。导出使用 JSON 或 CSV，含本地网络信息，请勿公开原始报告。

| Google Policies 显示 | 可得出的结论 |
|---|---|
| CN | 该次条款响应返回 CHN。即使公共 GeoIP 为 JP，仍以红色显示这条证据。 |
| 非 CN · JP 等 | 条款页本次返回有效的其他地区。无法据此确认平台是否曾给节点打标。 |
| UNKNOWN | 没有唯一有效代码、遇到验证、路径不稳、网络失败或未检测，不能作为通过。 |

Google Search 单独读取页脚地区。跳至香港域名不会推断为 CN。Gemini 的 WEB_OK 只表示网页响应。Claude 的 REDIRECT 只表示收到重定向。平台内部标签、登录后的模型权限和账号资格始终未知。IPure 缓存分数属于外部数据商，可能过时。

## 常用操作

- 最小化或点窗口关闭按钮会收进系统托盘。左击托盘恢复。用「退出」结束程序，正在执行的检测会先结束。没有托盘时点关闭直接退出。
- `direct` 不使用应用层代理，仍受 TUN、OpenClash、路由器策略影响。自定义输入 `http://host:port`、`https://host:port` 或 `socks5://host:port`。拒绝账号、密码、路径和参数。PAC、WPAD、绕过表及认证代理不在本版支持范围。
- 「独立 Edge」打开临时无头浏览器，使用所选路径。Edge · Google 明示 IP 仅在页面有明确 IP 提示时填写。Edge · Cloudflare 出口单独记录。不会连接你日常浏览器的登录会话。
- 「主动 DNS」通过配置的递归服务器发查询。勾选 Edge 后同时运行 STUN。二者可绕过应用代理。「系统路径对照」额外发出一次系统出口请求。三项默认关闭。若需要严格限定路径，保持关闭。
- 自动复核每 3–3600 秒可调。相同出口按缓存期限刷新，切换后若遇频率保护，会先清空旧结果。仅改变 Google 单站分流而主出口不变时，请手动复测。
- 记录在 `database\history.sqlite3`，默认导出目录为 `reports`。数据库和导出文件均为本地明文。关闭程序后可备份或移走数据库，下一次会新建。

## CLI 与开发

在项目目录用 PowerShell 运行。标准输出为 UTF-8 JSON。退出码 0 表示完成可归属的一轮或历史查询成功，1 表示出口无法确认，2 表示参数或运行错误。0 也可能含 CN、冲突和 UNKNOWN。

```powershell
.\dist\BINGNetScope\netscope-cli.exe scan --route http://127.0.0.1:3213
.\dist\BINGNetScope\netscope-cli.exe scan --route system --edge --no-save
.\dist\BINGNetScope\netscope-cli.exe history --date 2026-12-13 --limit 100
.\dist\BINGNetScope\netscope-cli.exe history --ip 203.0.113.1 --export reports\sample.csv
```

`--active` 开启主动 DNS，有 `--edge` 时也开启 STUN。`--compare` 额外检测系统出口。`--no-save` 仅跳过 SQLite，显式 `--export` 仍写文件。扫描输出一个对象，历史和导出 JSON 为数组。Agent 请先读 state，再读 policies、geo、search、notes 和 evidence，不要将 UNKNOWN 当成非 CN。

源码复现使用 Python 3.13 x64。已在项目内创建 `.venv`。全新环境先以 `python -m venv .venv` 创建，再执行以下命令。打包前退出已有实例，构建会替换本项目 dist 下的同名程序目录。

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe main.py gui
.\.venv\Scripts\python.exe -m PyInstaller -y --workpath work/build BINGNetScope.spec
```

详见 [调查与依据](RESEARCH.md)、[架构及分级](ARCHITECTURE.md)、[实测与遗留](TEST_REPORT.md)、[版本记录](CHANGELOG.md)。
