import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.monitor import Monitor
from core.network import U, exit_ip, public, route
from core.scheduler import interpret
from database.history import History, cell, export
from detectors.google_geo import parse
from detectors.services import search_parse


def sample():
    a = {"ip": "8.8.8.8", "loc": "JP", "ms": 450}
    e = {
        "start": a,
        "end": dict(a),
        "ipv4": a,
        "ipv6": {},
        "ipsb": {},
        "ipinfo": {},
        "ipure": {},
        "policies": {"region": "CN"},
        "gemini": {"service": "WEB_OK"},
        "search": {},
        "edge": {},
        "system": {},
        "local": {},
        "claude": {"service": "REDIRECT"},
    }
    return {
        "time": "2026-12-13T10:10:10",
        "mode": "direct",
        "route": "direct",
        "network": {"id": 1},
        "after": {"id": 1},
        "evidence": e,
        "duration_ms": 123,
    }


class Parse(unittest.TestCase):
    def test_countries(self):
        for iso, expected in zip(
            ["CHN", "JPN", "USA", "HKG", "TWN", "KOR", "ZZZ"],
            ["CN", "JP", "US", "HK", "TW", "KR", U],
        ):
            s = f'1, 2, 200, "{iso}"'
            self.assertEqual(parse(s + s, {"status": 200})["region"], expected)

    def test_ambiguous(self):
        m = parse('1,2,200,"JPN" 2,1,200,"CHN"', {"status": 200})
        self.assertEqual((m["region"], m["error"]), (U, "CONFLICT"))

    def test_fail_closed(self):
        for raw, status in [
            ('2,1,200,"CHN"', 403),
            ("x", 200),
            ('id="captcha-form"2,1,200,"USA"', 200),
        ]:
            self.assertEqual(parse(raw, {"status": status})["region"], U)

    def test_redirect(self):
        self.assertEqual(
            search_parse("", {"status": 302, "redirect": "www.google.com.hk"})[
                "region"
            ],
            U,
        )

    def test_footer(self):
        self.assertEqual(
            search_parse('<div class="uU7dJb">Japan</div>', {"status": 200})["region"],
            "JP",
        )

    def test_invalid_addresses(self):
        for x in ("127.0.0.1", "192.168.3.1", "::1", "<html>", None, "224.0.0.1"):
            self.assertEqual(public(x), U)

    def test_route_rejection(self):
        for x in [
            "ftp://x:4",
            "https://account:secret@host:443",
            "",
            "socks5://host",
            "http://a:1/?token=test",
        ]:
            with self.assertRaises(ValueError):
                route(x)

    def test_invalid_api(self):
        from detectors.geoip import geo

        with patch("detectors.geoip.fetch", return_value=("[]", {"status": 200})):
            self.assertEqual(asyncio.run(geo("ipure", None))["ip"], U)

    def test_google_ip_only_labeled(self):
        from detectors.browser import visible_google_ip

        self.assertEqual(visible_google_ip("IP address: 8.8.8.8"), "8.8.8.8")
        self.assertEqual(visible_google_ip("example IP 8.8.8.8"), U)


class Flow(unittest.TestCase):
    def test_retry_does_not_mix(self):
        d = sample()
        d["evidence"]["start"]["first_error"] = "TimeoutError"
        self.assertEqual(interpret(d)["ip"], U)

    def test_later_switch_back(self):
        m = Monitor()
        d = interpret(sample())
        m.done(0, d)
        self.assertEqual(m.check(1, d["after"], "1.1.1.1"), "WAIT")
        self.assertEqual(m.check(16, d["after"], d["ip"]), "SCAN")

    def test_conflict(self):
        r = interpret(sample())
        self.assertIn("Google 地区与公共 GeoIP 冲突", r["notes"])
        self.assertEqual(r["level"], "CN")
        self.assertEqual(r["account"], U)

    def test_stable_match(self):
        d = sample()
        d["evidence"]["policies"]["region"] = "JP"
        self.assertEqual(interpret(d)["level"], "MATCH")

    def test_switch(self):
        d = sample()
        d["evidence"]["end"]["ip"] = "1.1.1.1"
        r = interpret(d)
        self.assertEqual((r["state"], r["ip"], r["policies"]), ("CHANGED", U, U))

    def test_switch_interface(self):
        d = sample()
        d["after"]["id"] = 2
        self.assertEqual(interpret(d)["state"], "CHANGED")

    def test_no_end(self):
        d = sample()
        d["evidence"]["end"] = {}
        self.assertEqual(interpret(d)["state"], "UNVERIFIED")

    def test_split(self):
        d = sample()
        d["evidence"]["ipure"] = {"ip": "1.1.1.1", "usage": "hosting"}
        self.assertEqual(interpret(d)["usage"], U)

    def test_monitor(self):
        m = Monitor()
        d = interpret(sample())
        m.done(0, d)
        self.assertEqual(m.check(6, {"id": 1}, d["ip"]), "CACHED")
        self.assertEqual(m.check(6, {"id": 1}, "1.1.1.1"), "WAIT")
        self.assertEqual(m.check(16, {"id": 1}, "1.1.1.1"), "SCAN")
        self.assertEqual(m.check(30, {"id": 2}, d["ip"]), "SCAN")
        self.assertEqual(m.check(920, {"id": 1}, d["ip"]), "SCAN")
        self.assertEqual(m.check(925, {}, U), "OFFLINE")

    def test_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            db = History(p / "test.db")
            a = interpret(sample())
            db.add(a)
            a["time"] = "2026-12-14"
            db.add(a)
            self.assertEqual(len(db.query("8.8.8.8")), 2)
            self.assertEqual(len(db.query(date="2026-12-14")), 1)
            self.assertFalse(db.query("' or 1=1"))
            export(db.query(), p / "x.csv")
            export(db.query(), p / "x.json")
            raw = (p / "x.csv").read_bytes()
            self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
            self.assertIn(b"\r\n", raw)
            self.assertEqual(len(json.loads((p / "x.json").read_bytes())), 2)
            self.assertTrue(cell(" =cmd()").startswith("'"))


class Rejection(unittest.IsolatedAsyncioTestCase):
    async def test_proxy_without_fallback(self):
        async def reject(reader, writer):
            await reader.read(1024)
            writer.close()
            await writer.wait_closed()

        async with await asyncio.start_server(reject, "127.0.0.1", 0) as srv:
            port = srv.sockets[0].getsockname()[1]
            for scheme in ("http", "https", "socks5"):
                result = await exit_ip(f"{scheme}://127.0.0.1:{port}")
                self.assertEqual(result["ip"], U)
                self.assertIn("error", result)
