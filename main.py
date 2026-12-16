import argparse
import asyncio
import json
import sys

from core.scheduler import scan
from database.history import History, export


def cli():
    p = argparse.ArgumentParser(description="BING NetScope 1.1")
    p.add_argument(
        "command", choices=["scan", "history", "gui"], nargs="?", default="gui"
    )
    p.add_argument(
        "--route",
        default="system",
        help="system | direct | http(s)://host:port | socks5://host:port",
    )
    p.add_argument("--edge", action="store_true", help="独立 Edge 真实浏览器")
    p.add_argument(
        "--active", action="store_true", help="主动 DNS 与 Edge STUN，可能绕开代理"
    )
    p.add_argument("--compare", action="store_true", help="另发一次系统路径请求")
    p.add_argument("--no-save", action="store_true")
    p.add_argument("--ip", default="")
    p.add_argument("--date", default="")
    p.add_argument("--limit", type=int, default=300)
    p.add_argument("--export", metavar="PATH")
    args = p.parse_args()
    if args.command == "gui":
        from ui.hud import start

        return start()
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        if args.command == "scan":
            row = asyncio.run(scan(args.route, args.edge, args.active, args.compare))
            if not args.no_save:
                History().add(row)
            rows = [row]
        else:
            rows = History().query(args.ip, args.date, args.limit)
        if args.export:
            export(rows, args.export)
        print(
            json.dumps(rows[0] if args.command == "scan" else rows, ensure_ascii=False)
        )
        return int(args.command == "scan" and rows[0]["state"] != "STABLE")
    except Exception as e:
        print(json.dumps({"error": type(e).__name__, "state": "UNKNOWN"}))
        return 2


if __name__ == "__main__":
    sys.exit(cli())
