import json
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QInputDialog,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from core.network import U, route
from database.history import ROOT, export
from ui.style import BLUE, DIM, RED, YELLOW


def label(text, color=DIM, size=13, bold=False, mono=False):
    l = QLabel("")
    l.setTextFormat(Qt.PlainText)
    paint(l, text, color, size, bold, mono)
    return l


def paint(l, text, color=DIM, size=13, bold=False, mono=False):
    l.setText(str(text))
    font = '"Consolas","Microsoft YaHei UI"' if mono else '"Microsoft YaHei UI"'
    l.setStyleSheet(
        f"color:{color};font-family:{font};font-size:{size}px;font-weight:{700 if bold else 400};"
    )


def button(text, fn, primary=False):
    b = QPushButton(text)
    b.clicked.connect(lambda checked=False: fn())
    if primary:
        b.setObjectName("primary")
    return b


def save(parent, rows):
    path = ROOT / "reports"
    path.mkdir(exist_ok=True)
    default = str(path / ("NetScope_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ""))
    name, _kind = QFileDialog.getSaveFileName(
        parent, "导出本地报告", default, "JSON (*.json);;CSV (*.csv)"
    )
    if name:
        try:
            export(rows, name)
        except Exception as e:
            QMessageBox.warning(parent, "导出失败", str(e))


def detail(parent, row):
    if not row:
        return
    dlg = QDialog(parent)
    dlg.setWindowTitle("原始字段与响应摘要  /  " + row["time"])
    dlg.resize(810, 640)
    v = QVBoxLayout(dlg)
    v.addWidget(
        label("仅本地保存  ·  含公网地址与网络接口信息，分享前请脱敏。", YELLOW)
    )
    text = QPlainTextEdit()
    text.setReadOnly(True)
    text.setPlainText(json.dumps(row, ensure_ascii=False, indent=2))
    v.addWidget(text)
    v.addWidget(button("导出本次报告", lambda: save(dlg, [row])))
    dlg.exec()


class Records(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.db = parent.db
        self.setWindowTitle("历史记录   /   按出口比较地区变化")
        self.resize(1000, 520)
        v = QVBoxLayout(self)
        bar = QHBoxLayout()
        v.addLayout(bar)
        self.ip = QLineEdit()
        self.ip.setPlaceholderText("搜索 IPv4 / IPv6")
        self.date = QLineEdit()
        self.date.setPlaceholderText("日期前缀  YYYY-MM-DD")
        for box in (self.ip, self.date):
            bar.addWidget(box)
            box.returnPressed.connect(self.refresh)
        bar.addWidget(button("查询", self.refresh, True))
        bar.addWidget(button("同 IP 对比", self.same))
        bar.addWidget(button("标注本轮", self.annotate))
        bar.addWidget(button("导出查询结果", lambda: save(self, self.get(-1))))
        self.table = t = QTableWidget(0, 9)
        t.setHorizontalHeaderLabels(
            [
                "时间",
                "出口 IP",
                "人工标签",
                "Policies",
                "上次同 IP",
                "Search",
                "GeoIP",
                "Claude",
                "状态",
            ]
        )
        t.setSelectionBehavior(QAbstractItemView.SelectRows)
        t.setEditTriggers(QAbstractItemView.NoEditTriggers)
        t.verticalHeader().hide()
        t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        for col in (0, 1):
            t.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeToContents)
        t.cellDoubleClicked.connect(lambda i, j: detail(self, self.rows[i]))
        v.addWidget(t)
        v.addWidget(
            label(
                "双击查看证据  ·  仅显示最新 500 条，上次同 IP 取当前表内较早的记录。导出包含全部匹配项。"
            )
        )
        self.refresh()

    def get(self, limit):
        return self.db.query(self.ip.text().strip(), self.date.text().strip(), limit)

    def same(self):
        i = self.table.currentRow()
        if i >= 0:
            self.ip.setText(self.rows[i]["ip"])
            self.date.clear()
            self.refresh()

    def annotate(self):
        i = self.table.currentRow()
        if i < 0:
            QMessageBox.information(self, "标注本轮", "请先选中待标注的检测记录。")
            return
        d = self.rows[i]
        choices = ["未知", "已标记", "未标记", "清除"]
        choice, ok = QInputDialog.getItem(
            self,
            "标注本轮",
            "填写你已知的节点标签，仅用于对照，原始检测不变。",
            choices,
            0,
            False,
        )
        if ok:
            self.db.mark(d["record_id"], "" if choice == "清除" else choice)
            self.refresh()

    def refresh(self):
        self.rows = self.get(500)
        self.table.setRowCount(len(self.rows))
        seen = {}
        for i in reversed(range(len(self.rows))):
            d = self.rows[i]
            prev = seen.get(d["ip"], "—")
            if d["ip"] != U:
                seen[d["ip"]] = d["policies"]
            for j, x in enumerate(
                [
                    d["time"][:19].replace("T", " "),
                    d["ip"],
                    d.get("test_label") or "—",
                    d["policies"],
                    prev,
                    d["search"],
                    d["geo"],
                    d["claude"],
                    d["state"],
                ]
            ):
                t = QTableWidgetItem(str(x))
                from PySide6.QtGui import QColor

                if x == "CN" and j in (3, 5):
                    t.setForeground(QColor(RED))
                elif j == 4 and prev not in ("—", d["policies"]):
                    t.setForeground(QColor(YELLOW))
                self.table.setItem(i, j, t)


class Options(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("代理路径与探测选项  /  本次会话")
        v = QVBoxLayout(self)
        v.setContentsMargins(22, 20, 22, 22)
        v.setSpacing(13)
        v.addWidget(label("应用层路径  ·  仅影响本工具", BLUE, 15, True))
        self.mode = QComboBox()
        self.mode.setEditable(True)
        self.mode.addItems(["system", "http://127.0.0.1:3213", "direct"])
        self.mode.setCurrentText(parent.mode)
        v.addWidget(self.mode)
        v.addWidget(
            label(
                "system 跟随静态代理。direct 不用应用代理，仍经系统路由或 TUN。\nZoog 全局或分流请核对「路径详情」与参与分流的程序。\n支持自定义 http / https / socks5://主机:端口，不接受凭据。"
            )
        )
        self.step = QSpinBox()
        self.step.setRange(3, 3600)
        self.step.setSuffix(" 秒  ·  轻量复核间隔")
        self.step.setValue(parent.interval)
        v.addWidget(self.step)
        self.flags = []
        for s, b in zip(
            [
                "独立 Edge 检测（沿用所选路径）",
                "主动 DNS 检测及 Edge WebRTC（需勾选 Edge）",
                "额外比较 Windows 系统路径",
            ],
            parent.flags,
        ):
            flag = QCheckBox(s)
            flag.setChecked(b)
            v.addWidget(flag)
            self.flags.append(flag)
        v.addWidget(
            label(
                "主动 DNS、STUN 与系统对照可能经不同出口发出，暴露真实公网地址。\n浏览器使用临时会话，不访问已有用户资料。",
                YELLOW,
            )
        )
        v.addWidget(button("应用并重新检测", self.apply, True))

    def apply(self):
        try:
            route(self.mode.currentText().strip())
        except (ValueError, OSError):
            QMessageBox.warning(
                self,
                "路径不可用",
                "请检查代理格式或系统代理设置。不支持 PAC 或带凭据的 URL。",
            )
            return
        self.accept()
