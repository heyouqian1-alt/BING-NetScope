import asyncio
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from tests.test_engine import sample
from core.scheduler import interpret
from core.paths import reason
from core.network import U
from detectors.services import service
from detectors.google_geo import policies
from database.history import History


class RouteTests(unittest.TestCase):
    def test_tunnel(self):
        d = sample()
        d["network"]["interface"] = "ZoogVPN TUN"
        d["after"] = d["network"]
        self.assertIn("参考", interpret(d)["paths"]["label"])
        d["evidence"]["policies"]["interface"] = "ZoogVPN TUN"
        self.assertIn("隧道", interpret(d)["paths"]["label"])
        d["evidence"]["claude"]["interface"] = "WLAN"
        r = interpret(d)
        self.assertTrue(r["paths"]["mixed"])
        self.assertEqual(r["paths"]["global_or_split"], U)
        self.assertEqual(r["paths"]["public_ips"]["claude"], U)

    def test_openweb_requires_listener(self):
        d = sample()
        d["route"] = "http://127.0.0.1:3213"
        self.assertNotIn("Astrill", interpret(d)["paths"]["label"])
        d["network"]["openweb_listener"] = True
        d["after"] = d["network"]
        self.assertIn("Astrill", interpret(d)["paths"]["label"])

    def test_annotation(self):
        with tempfile.TemporaryDirectory() as f:
            h = History(Path(f) / "a.db")
            h.add(interpret(sample()))
            h.add(interpret(sample()))
            h.mark(h.query()[0]["record_id"], "未标记")
            self.assertEqual(h.query()[0]["test_label"], "未标记")
            self.assertEqual(h.query()[0]["policies"], "CN")
            self.assertNotIn("test_label", h.query()[1])
            with self.assertRaises(ValueError):
                h.mark(1, "=cmd()")

    def test_incomplete(self):
        for service_name in ("gemini", "claude", "search"):
            with patch(
                "detectors.services.page",
                return_value=(
                    "",
                    {"status": 200, "complete": False, "error": "TimeoutError"},
                ),
            ):
                m = asyncio.run(service(service_name, None))
                self.assertEqual(m["service"], U)
                self.assertEqual(reason(m), "正文超时")

    def test_retry_retains_proxy(self):
        proxy = "http://127.0.0.1:3213"
        with patch(
            "core.network.fetch",
            side_effect=[
                ("", {"error": "ReadTimeout", "status": 200, "ms": 6200}),
                ('2,1,200,"JPN"', {"status": 200, "ms": 580}),
            ],
        ) as fetch:
            m = asyncio.run(policies(proxy))
            self.assertEqual(m["region"], "JP")
            self.assertEqual(len(m["attempts"]), 2)
            self.assertEqual([x.args[1] for x in fetch.await_args_list], [proxy, proxy])

    def test_timeout_twice(self):
        with patch(
            "core.network.fetch",
            side_effect=[
                ("", {"status": U, "ms": 9000, "error": "TimeoutError"}),
                ("", {"status": 200, "ms": 12000, "error": "TimeoutError"}),
            ],
        ) as fetch:
            m = asyncio.run(policies(None))
            self.assertEqual(m["region"], U)
            self.assertIn("已重试", reason(m))
            self.assertEqual(fetch.await_count, 2)

    def test_no_challenge_retry(self):
        with patch(
            "core.network.fetch",
            return_value=("", {"status": 429, "ms": 800, "error": "TimeoutError"}),
        ) as fetch:
            self.assertEqual(asyncio.run(policies(None))["region"], U)
            self.assertEqual(fetch.await_count, 1)
