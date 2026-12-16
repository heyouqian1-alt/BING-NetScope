import asyncio
import re
import time
from datetime import datetime

from core.paths import describe, reason
from core.local import environment, snapshot
from core.network import IP4, IP6, U, exit_ip, route
from detectors.geoip import geo
from detectors.google_geo import country, policies
from detectors.services import service

_v6_cache: dict[str, tuple[float, dict]] = {}


async def safe(coro):
    try:
        return await coro
    except Exception as e:
        return {"error": type(e).__name__}


def interpret(d):
    e = d["evidence"]
    a, b = e["start"], e["end"]
    ip = a.get("ip", U)
    stable = (
        ip != U
        and ip == b.get("ip")
        and d["network"] == d["after"]
        and not a.get("first_error")
    )
    v4 = e["ipv4"].get("ip", U)
    v6 = e["ipv6"].get("ip", U)
    same = ip in (v4, v6) and ip != U
    notes = []
    d["paths"] = describe(d)
    d["policy_class"] = U
    d.update(
        state="STABLE"
        if stable
        else "UNVERIFIED"
        if U in (ip, b.get("ip", U)) or a.get("first_error")
        else "CHANGED",
        ip=U,
        ipv4=U,
        ipv6=U,
        asn=U,
        org=U,
        usage=U,
        reputation=U,
        geo=U,
        policies=U,
        search=U,
        gemini=U,
        claude=U,
        dns=U,
        webrtc=U,
        latency=a.get("ms", U),
        confidence=U,
        notes=notes,
        account=U,
        dual_stack=U,
        route_check=U,
        challenge=U,
        level=U,
    )
    if not stable:
        notes.append(
            "首尾出口或接口不一致，已隔离本轮结果"
            if d["state"] == "CHANGED"
            else "无法复核出口，结果未归属到任何 IP"
        )
        return d
    d.update(
        ip=ip,
        ipv4=ip if ":" not in ip else v4,
        ipv6=ip if ":" in ip else v6,
        policies=e["policies"].get("region", U),
        search=e["search"].get("region", U),
        gemini=e["gemini"].get("service", U),
        claude=e["claude"].get("service", U),
        dns=e["local"].get("dns", {}).get("resolver_exit", U),
        webrtc=e["edge"].get("webrtc", U),
        confidence="MEDIUM" if same else "LOW",
    )
    if d["policies"] == U:
        notes.append("Google 条款 · " + reason(e["policies"]))
    else:
        d["policy_class"] = "CN" if d["policies"] == "CN" else "NON_CN"
    if d["paths"]["mixed"]:
        notes.append("各站使用不同接口，可能存在分流")
    if e["policies"].get("attempts") and d["policies"] != U:
        notes.append("条款同路径重试后成功")
    if not same:
        notes.append("ipify 未复核主出口，可能为分流或连接失败")
    locs = set()
    d["geo"] = country(a.get("loc"))
    for val in [d["geo"], country(b.get("loc"))]:
        if val != U:
            locs.add(val)
    for name in ("ipsb", "ipinfo", "ipure"):
        item = e[name]
        if item.get("ip", U) == U:
            continue
        if item["ip"] != ip:
            notes.append(name + " 出口不同，数据单独保留")
            continue
        if item.get("region", U) != U:
            locs.add(item["region"])
        for key in ("asn", "org", "usage", "reputation"):
            if d[key] == U and item.get(key, U) != U:
                d[key] = item[key]
    if d["asn"] == U and str(d["org"]).startswith("AS"):
        d["asn"] = d["org"].split()[0][2:]
    if len(locs) > 1:
        notes.append("公共 GeoIP 数据源存在分歧")
    edge = e["edge"]
    google = {
        "Policies": d["policies"],
        "Search": d["search"],
        "Gemini 页面": e["gemini"].get("region", U),
        "Edge Policies": edge.get("policies", U),
        "Edge Search": edge.get("search", U),
    }
    valid = {k: v for k, v in google.items() if v != U}
    cn = [k for k, v in valid.items() if v == "CN"]
    if cn:
        notes.append("Google 返回 CN · " + " / ".join(cn))
    if any(v != l for v in valid.values() for l in locs):
        notes.append("Google 地区与公共 GeoIP 冲突")
    if len(set(valid.values())) > 1:
        notes.append("Google 各页面地区不一致")
    if e["policies"].get("error") == "CONFLICT":
        notes.append("条款正文包含多个国家码")
    if any(e[k].get("challenge") for k in ("search", "policies", "gemini", "edge")):
        notes.append("Google 出现验证或异常流量提示")
        d["challenge"] = "DETECTED"
    if d["usage"] in ("hosting", "datacenter"):
        notes.append("IPure 标记为数据中心网络")
    if d["reputation"] != U:
        if e["ipure"].get("stale") is True:
            notes.append("IPure 为历史缓存，信誉与分类仅供参考")
        if any(x.get("reports", 0) not in (U, 0) for x in e["ipure"].get("abuse", [])):
            notes.append("IPure 有历史滥用报告")
    for key in ("claude", "gemini"):
        if d[key] not in ("REDIRECT", "WEB_OK"):
            notes.append(
                key.title() + " · " + (reason(e[key]) if d[key] == U else d[key])
            )
    if e["local"].get("error"):
        notes.append("本机信息读取失败")
    if edge.get("error"):
        notes.append("Edge 探测未完成")
    sysip = e["system"].get("ip", U)
    if sysip != U:
        d["route_check"] = "MATCH" if sysip == ip else "DIFFERENT"
        if sysip != ip:
            notes.append("系统路径与所选出口不同")
    if edge.get("ip", U) not in (U, ip):
        notes.append("Edge 与所选出口不同")
    if edge.get("google_ip", U) not in (U, ip):
        notes.append("Google 显示的浏览器 IP 不同")
    if d["webrtc"] != U and any(i not in (d["ipv4"], d["ipv6"]) for i in d["webrtc"]):
        notes.append("WebRTC 暴露不同公网地址，请检查分流")
    if U not in (d["ipv4"], d["ipv6"]):
        x = e.get("v6geo", {}).get("region", U)
        y = e.get("v4geo", {}).get("region", U)
        if U not in (x, y):
            d["dual_stack"] = "GEO_MATCH" if x == y else "GEO_DIFF"
            if x != y:
                notes.append("IPv4 与 IPv6 地区不同")
    d["level"] = (
        "CN"
        if cn
        else "WARN"
        if notes
        else "MATCH"
        if d["policies"] != U and locs
        else U
    )
    return d


async def scan(mode="system", edge=False, active=False, compare=False, progress=None):
    start = time.perf_counter()
    before = await asyncio.to_thread(snapshot)
    proxy = route(mode)
    if mode == "system" and before["system"] != (proxy or "direct"):
        raise ValueError("system route changed")
    d = {
        "time": datetime.now().astimezone().isoformat(timespec="seconds"),
        "mode": mode,
        "route": proxy or "direct",
        "network": before,
        "evidence": {},
    }
    e = d["evidence"]

    async def run(name, coro):
        e[name] = await safe(coro)
        if progress and name in ("start", "policies"):
            progress(name, e[name])

    async def family(name, url):
        await run(name, exit_ip(proxy, url))
        addr = e[name].get("ip", U)
        if addr != U and name == "ipv6":
            await run("v6geo", geo("v6geo", proxy, addr))

    async def initial():
        r = await exit_ip(proxy)
        if r["ip"] == U and r.get("status") == U:
            await asyncio.sleep(0.2)
            retry = await exit_ip(proxy)
            retry["first_error"] = r.get("error", U)
            return retry
        return r

    v6_key = f"{before.get('signature', '')}|{proxy or 'direct'}"
    cached_v6 = _v6_cache.get(v6_key)
    v6_cached = (
        cached_v6 is not None
        and time.monotonic() - cached_v6[0] < 900
        and cached_v6[1].get("ip", U) == U
    )
    direct_plain = (
        proxy is None
        and not any("zoog" in x.casefold() for x in before.get("up", []))
        and not re.search(
            r"astrill|wireguard|wintun|\btun\b|\btap\b",
            str(before.get("interface", "")),
            re.I,
        )
    )

    jobs = [
        run("start", initial()),
        run("policies", policies(proxy, retry=not direct_plain)),
        family("ipv4", IP4),
        run("local", asyncio.to_thread(environment, active)),
    ]
    if v6_cached:
        e["ipv6"] = dict(cached_v6[1], cached=True)
    else:
        jobs.append(family("ipv6", IP6))
    e["search"] = {"status": "OFF", "region": U}
    jobs.extend(
        run(k, service(k, proxy, retry=(True if k == "claude" else not direct_plain)))
        for k in ("gemini", "claude")
    )
    jobs.extend(run(k, geo(k, proxy)) for k in ("ipinfo", "ipsb", "ipure"))
    e["edge"] = {"status": "OFF"}
    e["system"] = {"status": "OFF"}
    if edge:
        from detectors.browser import browser

        jobs.append(run("edge", browser(proxy, active)))
    if compare and mode != "system" and before["system"] != U:
        jobs.append(run("system", exit_ip(route(before["system"]))))
    await asyncio.gather(*jobs)
    if not v6_cached and e.get("ipv6", {}).get("ip", U) == U:
        _v6_cache[v6_key] = (time.monotonic(), dict(e["ipv6"]))
    elif e.get("ipv6", {}).get("ip", U) != U:
        _v6_cache.pop(v6_key, None)
    if mode == "system":
        e["system"] = {**e["start"], "basis": "same request"}
    if e["ipv6"].get("ip", U) != U and e["ipv4"].get("ip", U) != U:
        v4 = e["ipv4"]["ip"]
        if e["ipinfo"].get("ip") == v4:
            e["v4geo"] = e["ipinfo"]
        else:
            await run("v4geo", geo("v6geo", proxy, v4))
    await run("end", exit_ip(proxy))
    d["after"] = await asyncio.to_thread(snapshot)
    d["duration_ms"] = round((time.perf_counter() - start) * 1000)
    return interpret(d)
