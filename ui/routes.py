from PySide6.QtWidgets import QDialog, QVBoxLayout, QPlainTextEdit
from core.network import U
from core.paths import reason, describe
from ui.views import label
from ui.style import BLUE, YELLOW


def route_report(d):
    e = d["evidence"]
    p = d.get("paths") or describe(d)
    lines = [
        f"{p['label']}    /    {p['basis']}",
        f"参考接口    {p['reference']}      应用代理    {d['route'] if d['route'] != 'direct' else '无'}",
        f"活动 Zoog 接口    {', '.join(p['zoog_interfaces']) or '未观测到'}",
        "",
        "站点                 本机出站接口         HTTP    耗时 / 结果",
    ]
    for name, key in [
        ("Cloudflare", "start"),
        ("Google Policies", "policies"),
        ("Google Search", "search"),
        ("Gemini", "gemini"),
        ("Claude", "claude"),
        ("Cloudflare end", "end"),
    ]:
        item = e[key]
        text = (
            reason(item)
            if item.get("error")
            or item.get("challenge")
            or item.get("redirect")
            or item.get("region") == U
            else item.get("region", item.get("service", ""))
        )
        lines.append(
            f"{name:<20} {p['interfaces'][key]:<20} {str(item.get('status', U)):<7} {item.get('ms', '—')} ms   {text}"
        )
    lines.extend(["", "各站公开回显 IP"])
    for key, x in p["public_ips"].items():
        lines.append(f"{key:<22} {x}")
    lines.extend(["", "应用连接快照    /    已建立 TCP 数 · 指向系统代理数 · 本机接口"])
    for name, v in sorted(e["local"].get("apps", {}).items()):
        lines.append(
            f"{name:<22} {v['connections']:>3}    {v['to_system_proxy']:>3}    {', '.join(v.get('interfaces', [])) or U}"
        )
    return "\n".join(lines)


def show_routes(owner):
    if not owner.data:
        return
    dlg = QDialog(owner)
    dlg.setWindowTitle("路径详情  /  " + owner.data["time"])
    dlg.resize(810, 625)
    v = QVBoxLayout(dlg)
    v.addWidget(
        label(
            "本机接口与公网出口分开记录。Loopback 表示第一跳为本机代理。",
            BLUE,
            14,
            True,
        )
    )
    t = QPlainTextEdit()
    t.setReadOnly(True)
    t.setPlainText(route_report(owner.data))
    v.addWidget(t)
    v.addWidget(
        label(
            "应用分流、透明代理与浏览器可能各走不同路径。仅凭参考接口无法确认全局模式。",
            YELLOW,
        )
    )
    dlg.exec()
