import ctypes
import hashlib
import locale
import socket
import time

import psutil
import tzlocal

from core.network import U, public, system

_openweb_cache: tuple[str, float, bool] | None = None


def openweb_listener(proxy):
    global _openweb_cache
    if proxy != "http://127.0.0.1:3213":
        return False
    now = time.monotonic()
    if _openweb_cache and _openweb_cache[0] == proxy and now - _openweb_cache[1] < 30:
        return _openweb_cache[2]
    try:
        found = any(
            c.status == "LISTEN"
            and c.laddr.port == 3213
            and c.pid
            and psutil.Process(c.pid).name().lower() == "openweb.exe"
            for c in psutil.net_connections(kind="tcp")
        )
    except (OSError, psutil.Error):
        found = False
    _openweb_cache = (proxy, now, found)
    return found


def snapshot():
    idx = ctypes.c_uint32()
    dest = int.from_bytes(socket.inet_aton("1.1.1.1"), "little")
    err = ctypes.windll.iphlpapi.GetBestInterface(dest, ctypes.byref(idx))
    try:
        name = socket.if_indextoname(idx.value) if not err else U
        # Windows may expose internal labels, prefer friendly aliases when available.
        buf = ctypes.create_unicode_buffer(257)
        luid = ctypes.c_uint64()
        api = ctypes.windll.iphlpapi
        if not err and not api.ConvertInterfaceIndexToLuid(idx, ctypes.byref(luid)):
            if not api.ConvertInterfaceLuidToAlias(ctypes.byref(luid), buf, 257):
                name = buf.value
    except OSError:
        name = U
    up = sorted(k for k, v in psutil.net_if_stats().items() if v.isup)
    addresses = sorted(
        (k, v.address)
        for k, vs in psutil.net_if_addrs().items()
        if k in up
        for v in vs
        if v.family in (socket.AF_INET, socket.AF_INET6)
    )
    try:
        proxy = system() or "direct"
    except (OSError, ValueError):
        proxy = U
    return {
        "interface": name,
        "openweb_listener": openweb_listener(proxy),
        "index": idx.value,
        "up": up,
        "system": proxy,
        "signature": hashlib.sha256(str(addresses).encode()).hexdigest()[:16],
    }


def clients():
    wanted = {
        "claude.exe",
        "codex.exe",
        "chatgpt.exe",
        "antigravity.exe",
        "gemini.exe",
        "openweb.exe",
        "astrill.exe",
        "zoogvpn.exe",
    }
    seen = {}
    for p in psutil.process_iter(["name"]):
        name = (p.info["name"] or "").lower()
        if name in wanted:
            seen[p.pid] = name
    data = {
        n: {"connections": 0, "to_system_proxy": 0, "public_ip": U, "interfaces": []}
        for n in seen.values()
    }
    try:
        from urllib.parse import urlsplit

        interfaces = {
            x.address.split("%")[0]: name
            for name, items in psutil.net_if_addrs().items()
            for x in items
        }
        endpoint = urlsplit(system() or "")
        for c in psutil.net_connections(kind="tcp"):
            if c.pid in seen and c.status == "ESTABLISHED" and c.raddr:
                rec = data[seen[c.pid]]
                rec["connections"] += 1
                name = interfaces.get(c.laddr.ip.split("%")[0], U)
                if name not in rec["interfaces"]:
                    rec["interfaces"].append(name)
                if c.raddr.ip == endpoint.hostname and c.raddr.port == endpoint.port:
                    rec["to_system_proxy"] += 1
    except (psutil.Error, OSError, ValueError):
        pass
    return data


def dns_probe(active):
    import dns.resolver

    r = dns.resolver.Resolver()
    result = {
        "configured": [str(x) for x in r.nameservers],
        "resolver_exit": U,
        "probe": "OFF",
    }
    if active:
        result["probe"] = "o-o.myaddr.l.google.com TXT"
        try:
            result["answers"] = [
                public(x.to_text().strip('"'))
                for x in r.resolve("o-o.myaddr.l.google.com", "TXT", lifetime=3)
            ]
            known = set(result["answers"]) - {U}
            if len(known) == 1:
                result["resolver_exit"] = known.pop()
        except Exception as e:
            result["error"] = type(e).__name__
    return result


def environment(active=False):
    return {
        "timezone": tzlocal.get_localzone_name(),
        "language": locale.windows_locale.get(
            ctypes.windll.kernel32.GetUserDefaultUILanguage(), U
        ),
        "dns": dns_probe(active),
        "apps": clients(),
    }
