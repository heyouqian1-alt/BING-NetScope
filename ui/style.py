from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap

BLUE = "#6cafff"
GREEN = "#42dfb4"
RED = "#ff707d"
YELLOW = "#f6c46b"
WHITE = "#e7f0fc"
DIM = "#8b9db6"
BG = "#0b1019"
CSS = """
QWidget {background:#0b1019;color:#e7f0fc;font:10pt "Microsoft YaHei UI";}
QLabel {background:transparent;}
QFrame#card {background:#111b29;border:1px solid #233249;border-radius:10px;}
QPushButton,QComboBox,QSpinBox,QLineEdit {background:#172438;border:1px solid #2b4058;border-radius:6px;padding:7px 13px;}
QPushButton:hover {background:#203854;border-color:#5484ae;}
QPushButton:disabled {color:#72839c;}
QPushButton#primary {background:#54dcbc;color:#071c1c;border:0;font-weight:bold;}
QPushButton#primary:hover {background:#8deed6;}
QPlainTextEdit,QTableWidget {background:#101a28;border:1px solid #26364b;selection-background-color:#244669;
  gridline-color:#213046;font:10pt "Consolas","Microsoft YaHei UI";}
QHeaderView::section {color:#93aacc;background:#182437;padding:6px;border:0;}
QCheckBox {spacing:9px;}
QCheckBox::indicator {background:#223149;border:1px solid #3b526a;width:15px;height:15px;border-radius:4px;}
QCheckBox::indicator:checked {background:#42dfb4;border:3px solid #1e544b;width:11px;height:11px;}
QMenu {background:#122032;padding:4px;}
QMenu::item {padding:8px 25px;}
QMenu::item:selected {background:#213753;}
QToolTip {color:#e7f0fc;background:#19273a;padding:5px;}
"""


def emblem(color=GREEN, code=""):
    p = QPixmap(96, 96)
    p.fill(Qt.transparent)
    g = QPainter(p)
    g.setRenderHint(QPainter.Antialiasing)
    g.setBrush(QColor("#142535"))
    g.setPen(Qt.NoPen)
    g.drawRoundedRect(QRectF(1, 1, 94, 94), 21, 21)
    if code:
        f = g.font()
        f.setBold(True)
        f.setPixelSize(53)
        g.setFont(f)
        g.setPen(QColor(color))
        g.drawText(p.rect(), Qt.AlignCenter, code)
    else:
        g.setPen(QPen(QColor(color), 6))
        g.setBrush(Qt.NoBrush)
        for r in (17, 34):
            g.drawEllipse(QRectF(48 - r, 48 - r, 2 * r, 2 * r))
        g.drawLine(48, 48, 78, 18)
        g.setBrush(QColor(color))
        g.drawEllipse(QRectF(41, 41, 14, 14))
    g.end()
    return QIcon(p)
