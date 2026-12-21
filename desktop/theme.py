CYBER_QSS = """
QMainWindow, QWidget {
    background-color: #090d12;
    color: #dce6f2;
    font-family: "JetBrains Mono", "Consolas", "Segoe UI", monospace;
    font-size: 10pt;
}
QListWidget#Sidebar {
    background-color: #0c1118;
    border-right: 1px solid #1d2936;
    outline: none;
    padding-top: 8px;
}
QListWidget#Sidebar::item {
    padding: 11px 14px;
    margin: 2px 8px;
    border-radius: 6px;
    color: #8ba0b5;
}
QListWidget#Sidebar::item:hover {
    background-color: #131c27;
    color: #10d9a3;
}
QListWidget#Sidebar::item:selected {
    background-color: #112a29;
    color: #10d9a3;
    border: 1px solid #1a473f;
}
QFrame#PanelCard {
    background-color: #0f151d;
    border: 1px solid #1d2936;
    border-radius: 8px;
}
QLineEdit, QComboBox, QTextEdit, QSpinBox {
    background-color: #0b1016;
    border: 1px solid #223040;
    border-radius: 6px;
    padding: 6px 10px;
    color: #dce6f2;
}
QLineEdit:focus, QComboBox:focus, QTextEdit:focus {
    border: 1px solid #10d9a3;
}
QPushButton {
    background-color: #13212c;
    color: #10d9a3;
    border: 1px solid #1d4d42;
    border-radius: 6px;
    padding: 7px 14px;
    font-weight: bold;
}
QPushButton:hover {
    background-color: #10d9a3;
    color: #090d12;
}
QPushButton:disabled {
    background-color: #10161d;
    color: #495c6e;
    border: 1px solid #1c2630;
}
QPushButton#DangerBtn {
    border-color: #5c242b;
    color: #f87171;
    background-color: #241215;
}
QPushButton#DangerBtn:hover {
    background-color: #ef4444;
    color: #090d12;
}
QTableWidget, QTreeWidget {
    background-color: #0b1016;
    alternate-background-color: #0e141c;
    gridline-color: #1a2633;
    border: 1px solid #1d2936;
    border-radius: 6px;
    color: #dce6f2;
}
QTableWidget::item:selected, QTreeWidget::item:selected {
    background-color: #113031;
    color: #10d9a3;
}
QHeaderView::section {
    background-color: #101720;
    color: #8ba0b5;
    padding: 7px;
    border: none;
    border-bottom: 1px solid #1d2936;
    font-weight: bold;
}
"""
