import math
import random
from PySide6.QtCore import Qt, QTimer, QPropertyAnimation, QEasingCurve, QPointF, QRectF
from PySide6.QtGui import QPainter, QColor, QPen, QBrush, QConicalGradient, QFont
from PySide6.QtWidgets import QWidget, QLabel, QGraphicsOpacityEffect

class HackerRadarWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumSize(220, 220)
        self.angle = 0.0
        self.blips = [(0.35, 45, 1.0), (0.65, 140, 0.7), (0.50, 260, 0.9), (0.80, 315, 0.5)]
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(30)

    def _tick(self):
        self.angle = (self.angle + 3.0) % 360.0
        if random.random() < 0.03:
            self.blips.append((random.uniform(0.2, 0.88), random.uniform(0, 360), 1.0))
            if len(self.blips) > 7:
                self.blips.pop(0)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        size = min(self.width(), self.height()) - 16
        cx, cy, radius = self.width() / 2, self.height() / 2, size / 2
        painter.setPen(QPen(QColor(16, 217, 163, 55), 1))
        for factor in (1.0, 0.75, 0.5, 0.25):
            r = radius * factor
            painter.drawEllipse(QPointF(cx, cy), r, r)
        painter.drawLine(QPointF(cx - radius, cy), QPointF(cx + radius, cy))
        painter.drawLine(QPointF(cx, cy - radius), QPointF(cx, cy + radius))
        grad = QConicalGradient(QPointF(cx, cy), -self.angle)
        grad.setColorAt(0.0, QColor(16, 217, 163, 125))
        grad.setColorAt(0.2, QColor(16, 217, 163, 22))
        grad.setColorAt(0.28, QColor(16, 217, 163, 0))
        painter.setBrush(QBrush(grad))
        painter.setPen(Qt.NoPen)
        painter.drawEllipse(QPointF(cx, cy), radius, radius)
        rad = math.radians(self.angle)
        painter.setPen(QPen(QColor(16, 217, 163, 220), 2))
        painter.drawLine(QPointF(cx, cy), QPointF(cx + radius * math.cos(rad), cy + radius * math.sin(rad)))
        for dist_f, deg, intensity in self.blips:
            b_rad = math.radians(deg)
            painter.setBrush(QColor(16, 217, 163, int(190 * intensity)))
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(QPointF(cx + radius * dist_f * math.cos(b_rad), cy + radius * dist_f * math.sin(b_rad)), 4, 4)

class MatrixRainBanner(QWidget):
    def __init__(self, title="Sheldon IT Tools", parent=None):
        super().__init__(parent)
        self.setFixedHeight(84)
        self.title = title
        self.chars = "01ABCDEF9876543210"
        self.drops = [random.randint(0, 12) for _ in range(90)]
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._update_rain)
        self.timer.start(80)

    def _update_rain(self):
        for i in range(len(self.drops)):
            self.drops[i] = (self.drops[i] + 1) % 10
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#0b1016"))
        painter.setFont(QFont("JetBrains Mono", 9))
        cols = max(1, self.width() // 14)
        while len(self.drops) < cols:
            self.drops.append(random.randint(0, 10))
        for i in range(cols):
            y = self.drops[i] * 10
            painter.setPen(QColor(16, 217, 163, 55))
            painter.drawText(i * 14, y, random.choice(self.chars))
        painter.setPen(QColor("#dce6f2"))
        painter.setFont(QFont("Segoe UI", 16, QFont.Bold))
        painter.drawText(QRectF(20, 0, self.width() - 40, self.height()), Qt.AlignVCenter, self.title)

class PulseStatusBadge(QLabel):
    def __init__(self, text="Ready", parent=None):
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignCenter)
        self.setStyleSheet("background-color: #0e2623; color: #10d9a3; border: 1px solid #1a4d42; border-radius: 6px; padding: 4px 10px;")
        self.effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self.effect)
        self.anim = QPropertyAnimation(self.effect, b"opacity")
        self.anim.setDuration(750)
        self.anim.setStartValue(1.0)
        self.anim.setEndValue(0.4)
        self.anim.setEasingCurve(QEasingCurve.InOutSine)
        self.anim.setLoopCount(-1)

    def set_active(self, active: bool, label_text: str):
        self.setText(label_text)
        if active:
            self.setStyleSheet("background-color: #291519; color: #f87171; border: 1px solid #5c242b; border-radius: 6px; padding: 4px 10px;")
            self.anim.start()
        else:
            self.anim.stop()
            self.effect.setOpacity(1.0)
            self.setStyleSheet("background-color: #0e2623; color: #10d9a3; border: 1px solid #1a4d42; border-radius: 6px; padding: 4px 10px;")
