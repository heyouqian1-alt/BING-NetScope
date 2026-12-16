import re
from html import unescape

from core.network import U, page
from detectors.google_geo import challenge, country

SEARCH = "https://www.google.com/search?q=what+is+my+ip&hl=en"
GEMINI = "https://gemini.google.com/"
CLAUDE = "https://claude.ai/"


def footer_region(labels):
    import pycountry

    hits = set()
    for label in labels:
        label = unescape(label).strip()
        if not label or len(label) > 70:
            continue
        c = pycountry.countries.get(name=label) or pycountry.countries.get(
            common_name=label
        )
        if label in ("Taiwan", "South Korea", "Hong Kong"):
            hits.add({"Taiwan": "TW", "South Korea": "KR", "Hong Kong": "HK"}[label])
        elif c:
            hits.add(c.alpha_2)
    return hits.pop() if len(hits) == 1 else U


def search_parse(s, m):
    m["region"] = U
    if not challenge(s, m) and m["status"] == 200:
        labels = re.findall(
            r'<(?:div|span)[^>]*class=["\'][^"\']*\buU7dJb\b[^"\']*["\'][^>]*>([^<>]{1,70})<',
            s,
        )
        m["region"] = footer_region(labels)
        if m["region"] != U:
            m["footer"] = labels[:3]
    return m


async def service(key, proxy, retry=True):
    url = {"search": SEARCH, "gemini": GEMINI, "claude": CLAUDE}[key]
    s, m = await page(url, proxy, retry=retry, follow_same_host=(key == "claude"))
    if m.get("error") or m.get("complete") is False:
        m.update(region=U, eligibility=U, service=U)
        return m
    if key == "search":
        return search_parse(s, m)
    m.update(eligibility=U, service=U)
    status = m["status"]
    if key == "gemini":
        codes = sorted(set(re.findall(r'\[1,null,null,\d+,\d+,"([A-Z]{3})"', s)))
        m["matches"] = codes[:8]
        m["region"] = country(codes[0]) if status == 200 and len(codes) == 1 else U
    if challenge(s, m) or re.search("cf-chl-|<title>Just a moment", s, re.IGNORECASE):
        m["service"] = "CHALLENGE"
        m["challenge"] = True
        if key == "gemini":
            m["region"] = U
    elif status == 200:
        m["service"] = "WEB_OK"
        visible = re.sub(
            r"<[^>]+>",
            " ",
            re.sub(
                r"<(script|style)\b.*?</\1>", "", s, flags=re.DOTALL | re.IGNORECASE
            ),
        )
        hit = re.search(
            r"(?:Gemini|Claude) (?:is |isn.t |is not )?(?:currently )?(?:not )?(?:available|supported) in your (?:country|region)",
            visible,
            re.IGNORECASE,
        )
        if hit and re.search(r"not|n.t ", hit[0], re.IGNORECASE):
            m.update(service="REGION_NOTICE", notice=hit[0])
    elif m.get("redirect"):
        m["service"] = "REDIRECT"
    elif status != U:
        m["service"] = "HTTP_" + str(status)
    return m
