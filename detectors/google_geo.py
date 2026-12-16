import re

import pycountry

from core.network import U, page

TERMS = "https://policies.google.com/terms?hl=en-US"


def country(s):
    if not isinstance(s, str) or len(s) not in (2, 3):
        return U
    c = pycountry.countries.get(**{f"alpha_{len(s)}": s.upper()})
    return c.alpha_2 if c else U


def parse(raw, meta):
    codes = sorted(
        set(re.findall(r'(?<!\d)\d\s*,\s*\d\s*,\s*200\s*,\s*"([A-Z]{3})"', raw))
    )
    meta["matches"] = codes[:12]
    meta["region"] = U
    if codes:
        meta["fields"] = re.findall(
            r'(?<!\d)\d\s*,\s*\d\s*,\s*200\s*,\s*"[A-Z]{3}"', raw
        )[:5]
    if (
        not meta.get("error")
        and meta["status"] == 200
        and len(codes) == 1
        and not challenge(raw, meta)
    ):
        meta["region"] = country(codes[0])
    if len(codes) > 1:
        meta["error"] = "CONFLICT"
    elif meta["region"] == U:
        meta.setdefault("error", "UNRECOGNIZED")
    return meta


def challenge(raw, meta):
    if meta.get("challenge") or re.search(
        r'our systems have detected unusual traffic|id=["\']captcha-form|/sorry/index\?',
        raw,
        re.IGNORECASE,
    ):
        meta["challenge"] = True
        return True
    return False


async def policies(proxy, retry=True):
    return parse(*await page(TERMS, proxy, 2200000, retry=retry))
