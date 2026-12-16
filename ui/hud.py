import asyncio
import time

from PySide6.QtCore import QEvent, QLockFile, Qt, QThread, QTimer, Signal
from PySide6.QtWidgets import (
    QApplication,
    QPushButton,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMenu,
    QMessageBox,
    QSizePolicy,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from core.local import snapshot
from core.paths import describe, reason, label_result
from ui.routes import show_routes
from core.monitor import Monitor
from core.network import U, exit_ip, route
from core.scheduler import scan
from database.history import ROOT, History
from ui.style import BLUE, CSS, DIM, GREEN, RED, WHITE, YELLOW, emblem
from ui.views import Options, Records, button, detail, label, paint


class Task(QThread):
    result = Signal(object)
    partial = Signal(str, object)

    def __init__(self, owner, full):
        super().__init__(owner)
        self.full = full
        self.mode = owner.mode
        self.flags = owner.flags
        self.db = owner.db

    def run(self):
        try:
            if self.full:
                data = asyncio.run(
                    scan(self.mode, *self.flags, progress=self.partial.emit)
                )
                self.db.add(data)
            else:
                data = (snapshot(), asyncio.run(exit_ip(route(self.mode)))["ip"])
            self.result.emit(data)
        except Exception as e:
            self.result.emit(type(e).__name__)


class Panel(QWidget):
    def __init__(self, auto=True):
        super().__init__()
        self.db = History()
        self.monitor = Monitor()
        self.mode = "system"
        self.interval = 10
        self.flags = (False, False, False)
        self.job = self.data = None
        self.pending = self.exiting = self.configuring = False
        self.last_full = -999
        self.defer = False
        self.setWindowTitle("BING NetScope   /   V1.1.1")
        self.setWindowIcon(emblem())
        self.resize(950, 700)
        self.fields = {}
        body = QVBoxLayout(self)
        body.setContentsMargins(21, 14, 21, 16)
        body.setSpacing(12)
        top = QHBoxLayout()
        body.addLayout(top)
        mark = QLabel()
        mark.setPixmap(emblem().pixmap(38, 38))
        top.addWidget(mark)
        top.addSpacing(4)
        top.addWidget(label("BING NetScope", WHITE, 22, True))
        top.addWidget(label("  V1.1.1", DIM, 14, True, True))
        top.addStretch()
        self.status = label("等待检测")
        top.addWidget(self.status)
        self.live = label("●  LIVE", GREEN, 14, True, True)
        top.addSpacing(14)
        top.addWidget(self.live)

        def card(layout, h=False):
            frame = QFrame()
            frame.setObjectName("card")
            layout.addWidget(frame)
            box = (QHBoxLayout if h else QVBoxLayout)(frame)
            box.setContentsMargins(17, 13, 17, 13)
            box.setSpacing(8)
            return box

        strip = card(body, True)

        def field(box, key):
            l = label(U)
            l.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
            self.fields[key] = l
            l.setMinimumHeight(19)
            box.addWidget(l, 1)

        for key, name in [
            ("ip", "出口 IP  /  CF"),
            ("route", "路径"),
            ("asn", "ASN  /  运营商"),
            ("ms", "往返耗时"),
            ("stamp", "最近检测"),
        ]:
            col = QVBoxLayout()
            col.setSpacing(3)
            strip.addLayout(col, [24, 24, 26, 13, 13][len(self.fields)])
            col.addWidget(label(name, DIM, 12))
            field(col, key)
        mid = QHBoxLayout()
        body.addLayout(mid, 4)
        mid.setSpacing(12)
        left = card(mid)
        right = card(mid)

        def heading(box, text):
            box.addWidget(label(text, BLUE, 15, True, True))

        def pair(box, key, title):
            line = QHBoxLayout()
            box.addLayout(line)
            line.addWidget(label(title, DIM, 13))
            field(line, key)
            self.fields[key].setAlignment(Qt.AlignRight | Qt.AlignVCenter)

        heading(left, "01   GOOGLE GEO")
        hero = QHBoxLayout()
        left.addLayout(hero)
        hero.addWidget(label("Google Policies", WHITE, 18, True))
        field(hero, "policies")
        self.fields["policies"].setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.fields["policies"].setMinimumHeight(53)
        for key, title in [
            ("search", "Google Search"),
            ("gemini", "Gemini 页面 / 地区"),
            ("account", "账号资格"),
            ("challenge", "异常流量 / CAPTCHA"),
            ("geo", "Cloudflare  ·  IPinfo  ·  IP.SB"),
            ("edge", "Edge · Cloudflare 出口"),
            ("googleip", "Edge · Google 明示 IP"),
            ("edgegeo", "Edge 条款 / Search"),
        ]:
            pair(left, key, title)
        heading(right, "02   CLAUDE ENVIRONMENT")
        for key, title in [
            ("claude", "Claude 网页"),
            ("tls", "TLS / HTTP"),
            ("usage", "IP 类型 / 注册地"),
            ("score", "IPure 公开信誉"),
            ("vpn", "VPN / Proxy / Tor"),
            ("dns", "DNS 递归出口"),
            ("ipv6", "IPv6"),
            ("rtc", "WebRTC · STUN"),
            ("sys", "系统路径对照"),
            ("network", "路由接口 / 时区"),
        ]:
            pair(right, key, title)
        notes = card(body)
        row = QHBoxLayout()
        notes.addLayout(row)
        row.addWidget(label("03   DIAGNOSTICS", BLUE, 15, True, True))
        row.addStretch()
        self.conf = label("本机观测  ·  非平台内部评分")
        row.addWidget(self.conf)
        self.msg = label("正在初始化…")
        self.msg.setWordWrap(True)
        self.msg.setMinimumHeight(48)
        notes.addWidget(self.msg)
        bar = QHBoxLayout()
        body.addLayout(bar)
        self.go = button("立即检测", lambda: self.launch(True), True)
        bar.addWidget(self.go)
        self.auto = QPushButton()
        self.auto.setCheckable(True)
        self.auto.setMinimumWidth(147)
        self.auto.setCursor(Qt.PointingHandCursor)
        self.auto.setStyleSheet("""
        QPushButton {background:#202c3c;color:#b1bed1;border:1px solid #3d506b;border-radius:16px;
                     font: bold 10pt "Microsoft YaHei UI";padding:6px 14px;}
        QPushButton:checked {background:#123833;border:1px solid #299a81;color:#61f5ce;}
        QPushButton:hover {border:1px solid #94b5ce;}
        """)
        self.auto.setToolTip(
            "关闭后不再发起自动检测，当前请求会自然结束。可随时手动检测。"
        )
        self.auto.setChecked(auto)
        self.auto.toggled.connect(self.toggle_monitor)
        bar.addSpacing(5)
        bar.addWidget(self.auto)
        bar.addStretch()
        self.route_btn = button("路径详情", lambda: show_routes(self))
        self.route_btn.setEnabled(False)
        bar.addWidget(self.route_btn)
        self.opts = button("代理设置", self.settings)
        bar.addWidget(self.opts)
        bar.addWidget(button("历史记录", lambda: Records(self).exec()))
        self.more = button("详细报告", lambda: detail(self, self.data))
        self.more.setEnabled(False)
        bar.addWidget(self.more)
        bar.addWidget(button("退出", self.quit))
        self.tray = QSystemTrayIcon(emblem(DIM, "?"), self)
        self.menu = QMenu(self)
        self.menu.addAction("打开 NetScope", self.restore)
        self.menu.addAction("立即检测", lambda: self.launch(True))
        self.tray_switch = self.menu.addAction("自动监控")
        self.tray_switch.setCheckable(True)
        self.tray_switch.toggled.connect(self.auto.setChecked)
        self.menu.addAction("退出", self.quit)
        self.tray.setContextMenu(self.menu)
        self.tray.activated.connect(
            lambda r: self.restore() if r == QSystemTrayIcon.Trigger else None
        )
        self.tray.show()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.setInterval(self.interval * 1000)
        self.cooldown = QTimer(self)
        self.cooldown.setSingleShot(True)
        self.cooldown.timeout.connect(self.delayed)
        self.switch(auto)
        if auto:
            self.timer.start()
            QTimer.singleShot(40, self.start_if_on)
        else:
            self.clear_view("自动监控已关闭。可切换节点后点击「立即检测」。")

    def start_if_on(self):
        if self.auto.isChecked():
            self.launch(True)

    def toggle_monitor(self, on):
        self.switch(on)
        if on:
            self.monitor = Monitor()
            self.timer.start()
            self.launch(True)
        else:
            self.timer.stop()
            self.pending = False
            self.cooldown.stop()
            if self.defer:
                self.defer = False
                self.go.setEnabled(True)
                self.opts.setEnabled(True)
                paint(self.status, "已停止等待", DIM)
                paint(self.msg, "自动监控已关闭，可手动检测。", DIM)

    def restore(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def tray_state(self, region=U, stamp="--:--:--", color=DIM):
        self.tray.setIcon(emblem(color, region if region != U else "?"))
        self.tray.setToolTip(f"BING NetScope  ·  Policies {region}  ·  {stamp}")

    def switch(self, on):
        self.auto.setText("自动监控   ON   ●" if on else "○   OFF   自动监控")
        self.tray_switch.setChecked(on)
        self.tray_switch.setText(
            "自动监控已开 · 点击关闭" if on else "自动监控已关 · 点击开启"
        )
        paint(
            self.live,
            f"●  LIVE  {self.interval}s" if on else "Ⅱ  手动模式",
            GREEN if on else DIM,
            14,
            True,
            True,
        )

    def settings(self):
        self.configuring = True
        dlg = Options(self)
        if dlg.exec():
            self.mode = dlg.mode.currentText().strip()
            self.interval = dlg.step.value()
            self.flags = tuple(f.isChecked() for f in dlg.flags)
            self.timer.setInterval(self.interval * 1000)
            self.switch(self.auto.isChecked())
            self.monitor = Monitor()
            self.configuring = False
            self.launch(True)
        self.configuring = False

    def tick(self):
        if (
            self.auto.isChecked()
            and not self.job
            and not self.configuring
            and not self.defer
        ):
            self.launch(False)

    def clear_view(self, text):
        self.data = None
        self.more.setEnabled(False)
        self.route_btn.setEnabled(False)
        self.tray_state()
        for k in self.fields:
            self.show_value(k, U)
        paint(self.msg, text, DIM)
        paint(self.conf, "等待复核")

    def delayed(self):
        self.defer = False
        self.launch(True)

    def launch(self, full):
        if self.exiting or self.configuring or self.defer:
            return
        if self.job:
            if full and not self.job.full:
                self.pending = True
            return
        if full:
            self.clear_view("正在并行检测，等待首尾出口复核…")
            wait = 5 - (time.monotonic() - self.last_full)
            if wait > 0:
                self.defer = True
                self.opts.setEnabled(False)
                self.go.setEnabled(False)
                paint(self.status, "频率保护 · 即将复测", YELLOW)
                self.cooldown.start(int(wait * 1000) + 5)
                return
            self.last_full = time.monotonic()
            paint(self.status, "正在检测…", BLUE)
        self.go.setEnabled(not full)
        self.opts.setEnabled(False)
        task = self.job = Task(self, full)
        task.partial.connect(self.partial)
        task.result.connect(self.receive)
        task.finished.connect(self.finished)
        task.start()

    def partial(self, key, value):
        if key == "start":
            self.show_value("ip", value.get("ip", U), YELLOW)
        else:
            self.show_value(
                "policies",
                value.get("region", U),
                RED if value.get("region") == "CN" else YELLOW,
            )
        paint(self.status, "临时结果 · 等待出口复核", YELLOW)

    def receive(self, d):
        if isinstance(d, str):
            self.clear_view("检查代理设置、网络或本地数据库。错误类型  " + d)
            paint(self.status, "检测失败", RED)
            self.monitor.last = None
        elif isinstance(d, tuple):
            if not self.auto.isChecked():
                return
            state = self.monitor.check(time.monotonic(), *d)
            if state == "SCAN":
                self.pending = True
            elif state in ("WAIT", "OFFLINE"):
                self.clear_view("等待网络稳定并重新检测")
                paint(
                    self.status,
                    "出口不可确认" if state == "OFFLINE" else "切换中 · 等待复核",
                    YELLOW,
                )
        else:
            self.monitor.done(time.monotonic(), d)
            self.render(d)

    def finished(self):
        self.job.deleteLater()
        self.job = None
        self.go.setEnabled(True)
        self.opts.setEnabled(True)
        if self.exiting:
            QApplication.quit()
        elif self.pending:
            self.pending = False
            self.launch(True)

    def show_value(self, key, x, c=WHITE):
        l = self.fields[key]
        size = (
            (40 if x == "CN" else 28)
            if key == "policies" and x != U
            else (21 if key == "policies" else 14)
        )
        s = str(x)
        paint(l, s, DIM if x == U else c, size, True, True)
        l.setToolTip(s)
        if l.width() > 30 and l.fontMetrics().horizontalAdvance(s) > l.width():
            l.setText(l.fontMetrics().elidedText(s, Qt.ElideMiddle, l.width()))

    def render(self, d):
        self.data = d
        self.more.setEnabled(True)
        self.route_btn.setEnabled(True)
        put = self.show_value
        stamp = d["time"][11:19]
        put("stamp", stamp)
        put(
            "route",
            (d.get("paths") or describe(d))["label"],
        )
        e = d["evidence"]
        color = {"CN": RED, "WARN": YELLOW, "MATCH": GREEN}.get(d["level"], DIM)
        paint(
            self.conf,
            "出口置信度  " + d["confidence"] + "   /   非平台内部评分",
            DIM,
            12,
        )
        paint(
            self.msg,
            "  •  ".join(d["notes"]) or "未发现已知冲突，请同时检查 UNKNOWN 项。",
            YELLOW if d["notes"] else DIM,
            13,
        )
        paint(
            self.status,
            f"{d['state']}   ·   {d['duration_ms'] / 1000:.2f} s",
            color if d["state"] != "STABLE" else DIM,
        )
        region = d["policies"]
        rc = (
            RED
            if region == "CN"
            else DIM
            if region == U
            else GREEN
            if d["geo"] == region
            else YELLOW
        )
        self.tray_state(region, stamp, rc)
        if d["state"] != "STABLE":
            return
        for k in ("ip", "ipv6", "dns", "account"):
            put(k, d[k])
        put("policies", region if region in ("CN", U) else f"非 CN · {region}", rc)
        put(
            "search",
            label_result(d["search"], e["search"]),
            RED if d["search"] == "CN" else DIM if d["search"] == U else WHITE,
        )
        if d["policies"] == U:
            self.fields["policies"].setToolTip("UNKNOWN · " + reason(e["policies"]))
        if d["ipv6"] == U:
            put("ipv6", reason(e["ipv6"]) if e["ipv6"].get("error") else U, DIM)
        if e["local"].get("dns", {}).get("probe") == "OFF":
            put("dns", "未启用", DIM)
        put("challenge", d["challenge"], YELLOW)
        put("ms", str(d["latency"]) + " ms")
        put("asn", f"AS{d['asn']} {d['org']}" if d["asn"] != U else d["org"])
        gem = e["gemini"].get("region", U)
        gem_text = (
            reason(e["gemini"])
            if e["gemini"].get("error")
            else d["gemini"] + " / " + gem
        )
        put(
            "gemini",
            gem_text,
            YELLOW if e["gemini"].get("error") else RED if gem == "CN" else WHITE,
        )
        put(
            "geo",
            "  ·  ".join(
                [d["geo"]]
                + [
                    e[k].get("region", U) if e[k].get("ip") == d["ip"] else U
                    for k in ("ipinfo", "ipsb")
                ]
            ),
        )
        edge = e["edge"]
        put("edge", edge.get("ip", U))
        put("googleip", edge.get("google_ip", U))
        put(
            "edgegeo",
            " / ".join([edge.get("policies", U), edge.get("search", U)])
            if "engine" in edge
            else U,
        )
        put(
            "claude",
            reason(e["claude"]) if e["claude"].get("error") else d["claude"],
            GREEN
            if d["claude"] == "WEB_OK" and not e["claude"].get("error")
            else YELLOW,
        )
        cl = e["claude"]
        put(
            "tls",
            f"{cl.get('tls', U)}  /  {cl.get('status', U)}",
            GREEN if cl.get("tls") == "OK" else DIM,
        )
        ipure = e["ipure"] if e["ipure"].get("ip") == d["ip"] else {}
        put(
            "usage",
            str(d["usage"]) + " / " + ipure.get("registration", U) if ipure else U,
        )
        score = ipure.get("reputation", {}).get("purity", U)
        put(
            "score",
            str(score) + " / 100" + ("  ·  缓存" if ipure.get("stale") is True else "")
            if score != U
            else U,
            YELLOW,
        )
        put(
            "vpn",
            " / ".join(
                {True: "YES", False: "NO"}.get(ipure.get("flags", {}).get("is" + k), U)
                for k in ("Vpn", "Proxy", "Tor")
            )
            if ipure
            else U,
        )
        put("rtc", ", ".join(d["webrtc"]) if d["webrtc"] != U else U, YELLOW)
        if edge.get("status") == "OFF":
            for k in ("edge", "googleip", "edgegeo", "rtc"):
                put(k, "未启用", DIM)
        elif edge.get("stun") == "OFF":
            put("rtc", "未启用", DIM)
        put(
            "sys",
            "同一请求"
            if d["mode"] == "system"
            else ("未启用" if e["system"].get("status") == "OFF" else d["route_check"]),
            GREEN if d["route_check"] == "MATCH" and d["mode"] != "system" else WHITE,
        )
        put(
            "network", d["network"]["interface"] + " / " + e["local"].get("timezone", U)
        )

    def quit(self):
        self.exiting = True
        self.timer.stop()
        self.cooldown.stop()
        self.tray.hide()
        self.hide()
        if not self.job:
            QApplication.quit()

    def changeEvent(self, event):
        if (
            event.type() == QEvent.WindowStateChange
            and self.isMinimized()
            and QSystemTrayIcon.isSystemTrayAvailable()
        ):
            QTimer.singleShot(0, self.hide)
        super().changeEvent(event)

    def closeEvent(self, event):
        event.ignore()
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.hide()
        else:
            self.quit()


def start():
    app = QApplication([])
    app.setQuitOnLastWindowClosed(False)
    app.setStyleSheet(CSS)
    lock = QLockFile(str(ROOT / "netscope.lock"))
    if not lock.tryLock(0):
        QMessageBox.information(None, "BING NetScope", "已有窗口，请从系统托盘打开。")
        return 0
    win = Panel()
    win.show()
    return app.exec()
