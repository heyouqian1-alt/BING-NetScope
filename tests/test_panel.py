from unittest import TestCase
from unittest.mock import patch
from PySide6.QtWidgets import QApplication
from tests.test_engine import sample
from core.scheduler import interpret
from ui.hud import Panel
from ui.style import CSS


class Controls(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyleSheet(CSS)
        cls.app.setQuitOnLastWindowClosed(False)

    def setUp(self):
        self.win = Panel(auto=False)
        self.win.show()
        self.app.processEvents()

    def tearDown(self):
        self.win.timer.stop()
        self.win.tray.hide()
        self.win.hide()
        self.win.deleteLater()
        self.app.processEvents()

    def test_switch(self):
        w = self.win
        with patch.object(w, "launch") as call:
            self.assertFalse(w.timer.isActive())
            w.auto.click()
            self.assertTrue(w.timer.isActive())
            self.assertTrue(w.tray_switch.isChecked())
            call.assert_called_once_with(True)
            w.tray_switch.trigger()
            self.assertFalse(w.auto.isChecked())
            self.assertFalse(w.timer.isActive())
            w.tick()
            self.assertEqual(call.call_count, 1)
            w.go.click()
            self.assertEqual(call.call_count, 2)
            w.tray_switch.trigger()
            self.assertTrue(w.auto.isChecked())

    def test_display(self):
        for val, expected in [
            ("CN", "CN"),
            ("JP", "非 CN · JP"),
            ("UNKNOWN", "UNKNOWN"),
        ]:
            d = sample()
            d["evidence"]["policies"]["region"] = val
            d["network"]["interface"] = "test"
            d["after"]["interface"] = "test"
            self.win.render(interpret(d))
            self.assertEqual(self.win.fields["policies"].text(), expected)

    def test_minimize(self):
        w = self.win
        w.showMinimized()
        self.app.processEvents()
        self.app.processEvents()
        self.assertFalse(w.isVisible())
        self.assertTrue(w.tray.isVisible())
        w.restore()
        self.assertTrue(w.isVisible())
