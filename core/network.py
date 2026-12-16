import asyncio
import contextlib
import hashlib
import ipaddress
import re
import ssl
import time
import winreg
from urllib.parse import urljoin, urlsplit

import httpx
import psutil

CF = "https://www.cloudflare.com/cdn-cgi/trace"
IP4 = "https://api.ipify.org/"
IP6 = "https://api6.ipify.org/"
U = "UNKNOWN"


def system():
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
    ) as key:

        def get(name):
            try:
                return winreg.QueryValueEx(key, name)[0]
            except OSError:
                return None

        if get("AutoConfigURL"):
            raise ValueError("PAC 无法固定路径")
        if not get("ProxyEnable"):
            return None
        value = get("ProxyServer") or ""
        if "=" in value:
            value = dict(
                item.strip().split("=", 1) for item in value.split(";") if "=" in item
            ).get("https", "")
        return validate(value if "://" in value else "http://" + value)


def validate(value):
    u = urlsplit(value)
    if (
        u.scheme not in ("http", "https", "socks5")
        or not u.hostname
        or not u.port
        or u.username is not None
        or u.password is not None
        or u.path not in ("", "/")
        or u.query
        or u.fragment
        or re.search(r"[\x00-\x20\\@%?#]", value)
        or not re.fullmatch(r"[A-Za-z0-9.:_-]+", u.hostname)
    ):
        raise ValueError("仅接受无认证的 http/https/socks5://host:port")
    return value.rstrip("/")


def route(mode):
    if mode == "system":
        return system()
    if mode == "direct":
        return None
    return validate(mode)


def public(value, family=0):
    try:
        a = ipaddress.ip_address(str(value).strip())
        if a.is_global and not a.is_multicast and not getattr(a, "scope_id", None):
            if not family or family == a.version:
                return str(a)
    except ValueError:
        pass
    return U


def source_interface(stream):
    # Only retain an interface alias, never store local or remote socket addresses.
    try:
        addr = stream.get_extra_info("client_addr")[0].split("%")[0]
        if ipaddress.ip_address(addr).is_loopback:
            return "Loopback"
        names = [
            k
            for k, v in psutil.net_if_addrs().items()
            if any(x.address.split("%")[0] == addr for x in v)
        ]
        return names[0] if len(names) == 1 else U
    except (TypeError, IndexError, OSError, ValueError, AttributeError, psutil.Error):
        return U


async def fetch(url, proxy, limit=2200000, timeout=6, follow_same_host=False):
    start = time.perf_counter()
    # A rejected SOCKS handshake can precede httpcore attaching the stream to a connection.
    pending = None

    async def trace(event, info):
        nonlocal pending
        if event.endswith("connect_tcp.complete"):
            pending = info.get("return_value")
            meta["interface"] = source_interface(pending)
        if event.endswith("start_tls.complete"):
            pending = None

    meta = {"host": urlsplit(url).hostname, "status": U, "tls": U}
    try:
        async with (
            asyncio.timeout(timeout),
            httpx.AsyncClient(
                trust_env=False,
                proxy=proxy,
                timeout=timeout,
                follow_redirects=False,
                headers={
                    "Cache-Control": "no-cache",
                    "Accept-Language": "en-US,en;q=0.8",
                    "User-Agent": "BING-NetScope/1.1",
                },
            ) as client,
        ):
            target = url
            for hop in range(2):
                async with client.stream("GET", target, extensions={"trace": trace}) as r:
                    meta.update(status=r.status_code, tls="OK")
                    stream = r.extensions.get("network_stream")
                    tls = stream.get_extra_info("ssl_object") if stream else None
                    if tls:
                        meta["tls_version"] = tls.version()
                    if r.is_redirect:
                        loc = r.headers.get("location", "")
                        resolved = urljoin(target, loc) if loc else ""
                        dest = urlsplit(resolved)
                        if (
                            follow_same_host
                            and hop == 0
                            and loc
                            and dest.scheme in ("http", "https")
                            and dest.hostname == meta["host"]
                            and "/sorry/" not in dest.path
                        ):
                            meta["redirect_from"] = r.status_code
                            target = resolved
                            continue
                        meta["redirect"] = dest.hostname or meta["host"]
                        if "/sorry/" in dest.path:
                            meta["challenge"] = True
                    data = bytearray()
                    async for part in r.aiter_bytes(32768):
                        data.extend(part)
                        if len(data) > limit:
                            raise OverflowError()
                    meta.update(
                        complete=True,
                        sha256=hashlib.sha256(data).hexdigest(),
                        size=len(data),
                    )
                    return data.decode("utf-8", "replace"), meta
            return "", meta
    except Exception as e:
        meta["complete"] = False
        meta["error"] = type(e).__name__
        if (
            isinstance(e.__cause__, ssl.SSLError)
            or "SSL" in str(e)
            or "CERTIFICATE" in str(e)
        ):
            meta.update(tls="ERROR", error="TLS_ERROR")
        return "", meta
    finally:
        if pending is not None:
            with contextlib.suppress(Exception):
                await pending.aclose()
        meta["ms"] = round((time.perf_counter() - start) * 1000)


async def page(url, proxy, limit=3500000, retry=True, follow_same_host=False):
    """One retry on transient transport failure, never on a challenge or an HTTP refusal."""
    raw, m = await fetch(url, proxy, limit, 9, follow_same_host=follow_same_host)
    if (
        retry
        and m.get("error")
        in {
            "TimeoutError",
            "ConnectTimeout",
            "ReadTimeout",
            "ReadError",
            "RemoteProtocolError",
        }
        and m["status"] in (U, 200)
        and not m.get("challenge")
    ):
        await asyncio.sleep(0.3)
        raw, last = await fetch(url, proxy, limit, 12, follow_same_host=follow_same_host)
        last["attempts"] = [m, dict(last)]
        last["ms"] += m["ms"] + 300
        m = last
    return raw, m


async def exit_ip(proxy, url=CF):
    raw, meta = await fetch(url, proxy, 8192, 5.0)
    parts = dict(x.split("=", 1) for x in raw.splitlines() if "=" in x)
    ip = (
        public(parts.get("ip") if url == CF else raw, {IP4: 4, IP6: 6}.get(url, 0))
        if meta["status"] == 200
        else U
    )
    meta["ip"] = ip
    if url == CF:
        meta["loc"] = (
            parts.get("loc", U) if re.fullmatch("[A-Z]{2}", parts.get("loc", "")) else U
        )
    return meta
