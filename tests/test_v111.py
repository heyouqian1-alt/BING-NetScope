import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.monitor import Monitor
from core.network import U, fetch, page
from core.scheduler import interpret
from database.history import History
from detectors.services import service
from tests.test_engine import sample


class V111MonitorTests(unittest.TestCase):
    def test_changed_backoff_and_multipath_pool(self):
        m = Monitor()
        d = sample()
        d["evidence"]["end"]["ip"] = "9.9.9.9"
        r1 = interpret(d)
        self.assertEqual(r1["state"], "CHANGED")

        m.done(0, r1)
        # changed_streak=1 => due=30s; 同一网络下 8.8.8.8 / 9.9.9.9 已入池，立即命中 CACHED
        self.assertEqual(m.check(5, r1["after"], "8.8.8.8"), "CACHED")
        self.assertEqual(m.check(5, r1["after"], "9.9.9.9"), "CACHED")
        # 切换到一个不在池内的全新 IP 且未到退避时间 => WAIT；到 30s => SCAN
        self.assertEqual(m.check(10, r1["after"], "1.1.1.1"), "WAIT")
        self.assertEqual(m.check(30, r1["after"], "1.1.1.1"), "SCAN")

        # 连续第二次 CHANGED => due = now + 60s
        m.done(30, r1)
        self.assertEqual(m.check(89, r1["after"], "1.1.1.1"), "WAIT")
        self.assertEqual(m.check(90, r1["after"], "1.1.1.1"), "SCAN")

    def test_single_offline_debounce(self):
        m = Monitor()
        d = interpret(sample())
        m.done(0, d)
        self.assertEqual(m.check(10, d["after"], U), "OFFLINE")
        # 仅失败 1 次不应清空 self.last，恢复原 IP 后仍为 CACHED
        self.assertIsNotNone(m.last)
        self.assertEqual(m.check(15, d["after"], d["ip"]), "CACHED")
        # 连续 2 次失败才清空 self.last
        self.assertEqual(m.check(20, d["after"], U), "OFFLINE")
        self.assertEqual(m.check(25, d["after"], U), "OFFLINE")
        self.assertIsNone(m.last)
        self.assertEqual(m.check(30, d["after"], d["ip"]), "SCAN")

    def test_direct_cn_ttl_900(self):
        m = Monitor()
        d = sample()
        d["evidence"]["start"] = {"ip": "117.136.38.4", "loc": "CN", "ms": 50}
        d["evidence"]["end"] = {"ip": "117.136.38.4", "loc": "CN", "ms": 50}
        d["evidence"]["ipv4"] = {"ip": "117.136.38.4"}
        d["evidence"]["policies"] = {}
        r = interpret(d)
        self.assertEqual((r["state"], r["geo"], r["policies"]), ("STABLE", "CN", U))
        m.done(100, r)
        self.assertEqual(m.ttl, 1000)
        self.assertEqual(m.check(999, r["after"], r["ip"]), "CACHED")
        self.assertEqual(m.check(1000, r["after"], r["ip"]), "SCAN")


class V111NetworkAndHistoryTests(unittest.IsolatedAsyncioTestCase):
    async def test_same_host_redirect_and_cross_host_block(self):
        async def handler(reader, writer):
            req = await reader.read(2048)
            first_line = req.decode("utf-8", "replace").splitlines()[0]
            path = first_line.split(" ")[1]
            if path == "/start":
                body = b""
                resp = (
                    b"HTTP/1.1 302 Found\r\n"
                    b"Location: /login\r\n"
                    b"Content-Length: 0\r\n"
                    b"Connection: close\r\n\r\n"
                )
            elif path == "/login":
                body = b"<html><body>Claude OK</body></html>"
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/html\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
            elif path == "/cross":
                resp = (
                    b"HTTP/1.1 302 Found\r\n"
                    b"Location: https://evil.example.com/landing\r\n"
                    b"Content-Length: 0\r\n"
                    b"Connection: close\r\n\r\n"
                )
            else:
                resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            writer.write(resp)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        async with await asyncio.start_server(handler, "127.0.0.1", 0) as srv:
            port = srv.sockets[0].getsockname()[1]
            raw, meta = await fetch(f"http://127.0.0.1:{port}/start", None, follow_same_host=True)
            self.assertEqual(meta["status"], 200)
            self.assertEqual(meta["redirect_from"], 302)
            self.assertIn("Claude OK", raw)

            _, cross_meta = await fetch(f"http://127.0.0.1:{port}/cross", None, follow_same_host=True)
            self.assertEqual(cross_meta["status"], 302)
            self.assertEqual(cross_meta["redirect"], "evil.example.com")

            with patch("detectors.services.CLAUDE", f"http://127.0.0.1:{port}/start"):
                svc = await service("claude", None)
                self.assertEqual(svc["service"], "WEB_OK")

    async def test_page_no_retry_flag(self):
        with patch(
            "core.network.fetch",
            return_value=("", {"status": U, "ms": 9000, "error": "TimeoutError"}),
        ) as mocked:
            _, meta = await page("https://example.com", None, retry=False)
            self.assertEqual(mocked.await_count, 1)
            self.assertNotIn("attempts", meta)


class V111HistoryTests(unittest.TestCase):
    def test_max_rows_prune_and_date_query(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = History(Path(tmp) / "h.sqlite3", max_rows=5)
            base = interpret(sample())
            for i in range(8):
                row = dict(base)
                row["time"] = f"2026-12-1{i % 2}T00:0{i}:00+08:00"
                db.add(row)
            rows = db.query(limit=20)
            self.assertEqual(len(rows), 5)
            d1 = db.query(date="2026-12-11")
            self.assertTrue(d1)
            self.assertTrue(all(r["time"].startswith("2026-12-11") for r in d1))
