"""Present observed local paths separately from public addresses."""

import re
from core.network import U


def is_zoog(label):
    return "zoog" in str(label).casefold()


def describe(d):
    net, evidence = d["network"], d["evidence"]
    proxy = d["route"]
    hops = {
        k: evidence[k].get("interface", U)
        for k in ("start", "policies", "search", "gemini", "claude", "end")
    }
    observed = set(hops.values()) - {U, "Loopback"}
    tunnels = [x for x in net.get("up", []) if is_zoog(x)]
    ref = net.get("interface", U)
    if proxy != "direct":
        name = (
            proxy.replace("http://", "HTTP ")
            .replace("https://", "HTTPS ")
            .replace("socks5://", "SOCKS5 ")
        )
        if proxy == "http://127.0.0.1:3213" and net.get("openweb_listener"):
            name = "Astrill · OpenWeb"
        basis = "应用代理，远端出口按站点核对"
    elif any(is_zoog(n) for n in observed):
        name = (
            "Zoog · 混合接口"
            if any(not is_zoog(n) for n in observed)
            else "Zoog · 隧道"
        )
        basis = "请求套接字本地接口"
    elif is_zoog(ref):
        name = "Zoog · 参考路由"
        basis = "参考路由为 Zoog，逐站路径待确认"
    elif tunnels:
        name = "多接口 · Zoog 启用"
        basis = "启用隧道不证明所有请求经过它"
    elif re.search("astrill|wireguard|wintun|\\btun\\b|\\btap\\b", ref, re.I):
        name = ref + " · 参考路由"
        basis = "参考接口"
    else:
        name = "系统路由 · " + ref
        basis = "无应用代理，路由器策略未知"
    return {
        "label": name,
        "basis": basis,
        "interfaces": hops,
        "reference": ref,
        "zoog_interfaces": tunnels,
        "mixed": len(observed) > 1 and proxy == "direct",
        "global_or_split": U,
        "router_policy": U,
        "public_ips": {
            "cloudflare": evidence["start"].get("ip", U),
            "edge_cloudflare": evidence["edge"].get("ip", U),
            "edge_google": evidence["edge"].get("google_ip", U),
            "claude": U,
            "gemini": U,
        },
    }


def reason(m):
    if m.get("status") == "OFF":
        return "未启用"
    if m.get("challenge"):
        return "验证页"
    error = m.get("error", "")
    if "Timeout" in error:
        return ("正文超时" if m.get("status") == 200 else "请求超时") + (
            " · 已重试" if m.get("attempts") else ""
        )
    if m.get("redirect"):
        return "重定向"
    if isinstance(m.get("status"), int) and m["status"] != 200:
        return "HTTP " + str(m["status"])
    return {
        "CONFLICT": "多国家码冲突",
        "TLS_ERROR": "TLS 失败",
        "ProxyError": "代理失败",
        "ConnectError": "连接失败",
        "UNRECOGNIZED": "未提取地区",
        "OverflowError": "响应过大",
    }.get(error, "读取失败" if error else "未提取地区" if m.get("status") == 200 else U)


def label_result(region, m):
    return region if region != U else reason(m)
