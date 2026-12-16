import json

from core.network import U, fetch, public
from detectors.google_geo import country


def clean(x):
    if isinstance(x, (bool, int, float)):
        return x
    return x[:100] if isinstance(x, str) and x.strip() else U


def select(obj, keys):
    return {k: clean(obj.get(k)) for k in keys.split()}


async def geo(which, proxy, ip=None):
    urls = {
        "ipinfo": "https://ipinfo.io/json",
        "ipsb": "https://api.ip.sb/geoip",
        "ipure": "https://ipure.dev/api/lookup",
        "v6geo": f"https://ipinfo.io/{ip}/json",
    }
    raw, m = await fetch(urls[which], proxy, 250000, 5)
    m.update(ip=U, region=U)
    if m["status"] != 200:
        return m
    try:
        x = json.loads(raw)
        addr = public(x.get("ip"))
        if addr == U or ip and ip != addr:
            raise ValueError()
        if which == "ipure":
            g = x.get("geo") or {}
            a = x.get("asn") or {}
            m.update(
                region=country(g.get("country")),
                city=clean(g.get("city")),
                registration=country((x.get("registry") or {}).get("country")),
                usage=clean(x.get("usageType")),
                asn=clean(a.get("asn")),
                org=clean(a.get("org")),
                flags=select(
                    x.get("flags") or {}, "isProxy isVpn isHosting isMobile isTor"
                ),
                stale=clean(x.get("stale")),
                queriedAt=clean(x.get("queriedAt")),
                reputation=select(x.get("risk") or {}, "purity riskPoints level"),
                abuse=[
                    select(t, "source score reports lastReportedAt")
                    for t in (x.get("abuse") or [])[:10]
                ],
                lists=[
                    select(t, "zone listed") for t in (x.get("blocklists") or [])[:25]
                ],
            )
        else:
            m.update(
                region=country(x.get("country_code") or x.get("country")),
                city=clean(x.get("city")),
                org=clean(x.get("org") or x.get("asn_organization")),
                asn=clean(x.get("asn")),
            )
        m["ip"] = addr
    except (ValueError, TypeError, AttributeError, KeyError):
        m.update(error="SCHEMA", region=U, ip=U)
    return m
