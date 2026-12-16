import asyncio
import re

from core.network import CF, U, public
from detectors.google_geo import TERMS, parse
from detectors.services import SEARCH, footer_region

ICE = """async () => {
 const found = [];
 const pc = new RTCPeerConnection({iceServers:[{urls:'stun:stun.l.google.com:19302'}]});
 try {
   pc.createDataChannel('probe');
   const done = new Promise(resolve=>{
     pc.onicecandidate = ({candidate:c}) => {
       if (!c) resolve();
       else if (c.type==='srflx') found.push(c.address);
     };
     setTimeout(resolve, 3600);
   });
   await pc.setLocalDescription(await pc.createOffer());
   await done;
   return found;
 } finally {pc.close();}
}"""


def visible_google_ip(text):
    match = re.search(r"(?im)^([a-f0-9:.]{3,45})\s*\nYour public IP address\b", text)
    if not match:
        match = re.search(
            r"(?im)^\s*(?:IP address|IP 地址|IP 位址)\s*[:：]\s*([a-f0-9:.]{3,45})(?:\s|$)",
            text,
        )
    return public(match[1]) if match else U


async def browser(proxy, active=False):
    from playwright.async_api import async_playwright

    out = {
        "ip": U,
        "policies": U,
        "search": U,
        "google_ip": U,
        "webrtc": U,
        "stun": "ON" if active else "OFF",
        "language": U,
        "engine": "Microsoft Edge / isolated",
        "route": proxy or "direct",
    }
    async with asyncio.timeout(20), async_playwright() as pw:
        browser = await pw.chromium.launch(
            channel="msedge",
            headless=True,
            proxy={"server": proxy} if proxy else None,
            args=[] if proxy else ["--no-proxy-server"],
            timeout=6500,
        )
        try:
            ctx = await browser.new_context()

            async def tab(name, url):
                page = await ctx.new_page()
                try:
                    if name == "ice":
                        out["language"] = await page.evaluate("navigator.languages")
                        if active:
                            ips = await page.evaluate(ICE)
                            valid = sorted(set(map(public, ips)) - {U})
                            if valid:
                                out["webrtc"] = valid
                        return
                    r = await page.goto(
                        url, wait_until="domcontentloaded", timeout=11500
                    )
                    from urllib.parse import urlsplit

                    end = urlsplit(page.url)
                    out[name + "_http"] = r.status
                    out[name + "_host"] = end.hostname
                    if end.scheme != "https" or (r.status != 200 and name != "search"):
                        return
                    if name == "trace" and end.hostname == "www.cloudflare.com":
                        raw = await page.locator("body").inner_text(timeout=1200)
                        out["ip"] = public(
                            dict(
                                x.split("=", 1) for x in raw.splitlines() if "=" in x
                            ).get("ip")
                        )
                    elif name == "terms" and end.hostname == "policies.google.com":
                        out["policies"] = parse(
                            await page.content(), {"status": r.status}
                        )["region"]
                    elif name == "search" and end.hostname in (
                        "www.google.com",
                        "www.google.com.hk",
                    ):
                        visible = await page.locator("body").inner_text(timeout=1500)
                        out["google_ip"] = visible_google_ip(visible)
                        if (
                            "/sorry/" in end.path
                            or "unusual traffic" in visible.lower()
                        ):
                            out["challenge"] = True
                            return
                        if r.status != 200:
                            return
                        labels = await page.locator(
                            ".uU7dJb, #fbar, footer"
                        ).all_inner_texts()
                        out["search"] = footer_region(
                            [l for s in labels for l in s.splitlines()[:1]]
                        )
                except Exception as e:
                    out[name + "_error"] = type(e).__name__
                finally:
                    await page.close()

            await asyncio.gather(
                tab("ice", None),
                tab("trace", CF),
                tab("terms", TERMS),
                tab("search", SEARCH),
            )
        finally:
            await browser.close()
    return out
