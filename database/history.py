import csv
import json
import sqlite3
import sys
from contextlib import closing, contextmanager
from pathlib import Path

ROOT = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parents[1]
)
if (
    getattr(sys, "frozen", False)
    and ROOT.name == "BINGNetScope"
    and ROOT.parent.name == "dist"
):
    ROOT = ROOT.parent.parent
FIELDS = [
    "time",
    "mode",
    "route",
    "state",
    "ip",
    "ipv4",
    "ipv6",
    "asn",
    "org",
    "usage",
    "geo",
    "policies",
    "search",
    "gemini",
    "claude",
    "reputation",
    "dns",
    "webrtc",
    "latency",
    "confidence",
    "level",
    "notes",
    "duration_ms",
    "policy_class",
    "test_label",
    "paths",
]


class History:
    def __init__(self, path=None, max_rows=2000):
        self.path = Path(path or ROOT / "database" / "history.sqlite3")
        self.max_rows = max_rows
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as c:
            c.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, stamp TEXT, ip TEXT, v4 TEXT, v6 TEXT, doc TEXT);
            CREATE INDEX IF NOT EXISTS by_ip ON runs(ip,stamp);
            CREATE INDEX IF NOT EXISTS by_stamp ON runs(stamp);
            """)

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.path, timeout=4)) as conn, conn:
            yield conn

    def add(self, d):
        with self.connect() as c:
            c.execute(
                "INSERT INTO runs(stamp,ip,v4,v6,doc) VALUES(?,?,?,?,?)",
                (
                    d["time"],
                    d["ip"],
                    d["ipv4"],
                    d["ipv6"],
                    json.dumps(d, ensure_ascii=False),
                ),
            )
            if self.max_rows and self.max_rows > 0:
                c.execute(
                    "DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT ?)",
                    (self.max_rows,),
                )

    def mark(self, record_id, label):
        if label not in ("已标记", "未标记", "未知", ""):
            raise ValueError("错误标签")
        with self.connect() as c:
            result = c.execute(
                "UPDATE runs SET doc=json_set(doc,'$.test_label',?) WHERE id=?",
                (label, record_id),
            )
            if not result.rowcount:
                raise LookupError("记录不存在")

    def query(self, ip="", date="", limit=300):
        clauses = []
        params = []
        if ip:
            clauses.append("(instr(ip,?) OR instr(v4,?) OR instr(v6,?))")
            params.extend((ip, ip, ip))
        if date:
            clauses.append("(stamp >= ? AND stamp < ?)")
            params.extend((date, date + "\uffff"))
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        sql = f"SELECT doc,id FROM runs {where}ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self.connect() as c:
            return [dict(json.loads(t[0]), record_id=t[1]) for t in c.execute(sql, params)]


def cell(x):
    if isinstance(x, (dict, list)):
        return json.dumps(x, ensure_ascii=False)
    s = str(x)
    return (
        "'" + s
        if s.lstrip().startswith(("=", "+", "-", "@"))
        or s.startswith(("\t", "\r", "\n"))
        else s
    )


def export(rows, path):
    path = Path(path)
    if path.suffix.lower() == ".json":
        path.write_text(
            json.dumps(rows, ensure_ascii=False, indent=2),
            encoding="utf-8",
            newline="\n",
        )
    elif path.suffix.lower() == ".csv":
        with path.open("w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(FIELDS + ["network", "evidence"])
            for row in rows:
                w.writerow(
                    [cell(row.get(k, "")) for k in FIELDS + ["network", "evidence"]]
                )
    else:
        raise ValueError("请选择 .csv 或 .json")
