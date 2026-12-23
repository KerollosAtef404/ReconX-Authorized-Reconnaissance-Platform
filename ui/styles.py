
APP_STYLE = """
QMainWindow, QWidget {
    background-color: #0F172A;
    color: #E2E8F0;
    font-family: "Segoe UI";
    font-size: 10pt;
}

/* Sidebar */

QFrame#Sidebar {
    background-color: #111C30;
    border-right: 1px solid #263750;
}

QLabel#Logo {
    color: #60A5FA;
    font-size: 23pt;
    font-weight: bold;
}

QLabel#PageTitle {
    color: #F8FAFC;
    font-size: 22pt;
    font-weight: bold;
}

QLabel#Subtitle {
    color: #94A3B8;
    font-size: 10pt;
}

QLabel#SectionTitle {
    color: #EAF2FF;
    font-size: 13pt;
    font-weight: bold;
}

QLabel#Status {
    color: #4ADE80;
    font-weight: bold;
}

/* Navigation */

QPushButton#NavButton {
    background-color: transparent;
    color: #A8B8CF;
    text-align: left;
    padding: 12px 14px;
    border: none;
    border-radius: 8px;
}

QPushButton#NavButton:hover {
    background-color: #1D2D46;
    color: #FFFFFF;
}

QPushButton#NavButton:checked {
    background-color: #1E40AF;
    color: #FFFFFF;
}

/* Cards */

QFrame#StatCard, QFrame#ContentCard {
    background-color: #17263D;
    border: 1px solid #2B405E;
    border-radius: 12px;
}

QLabel#StatTitle {
    color: #9FB1CA;
    font-size: 10pt;
}

QLabel#StatValue {
    color: #F8FAFC;
    font-size: 25pt;
    font-weight: bold;
}

/* Buttons */

QPushButton#PrimaryButton {
    background-color: #2563EB;
    color: #FFFFFF;
    border: 1px solid #3B82F6;
    border-radius: 8px;
    padding: 10px 18px;
    font-weight: bold;
}

QPushButton#PrimaryButton:hover {
    background-color: #1D4ED8;
}

QPushButton#PrimaryButton:pressed {
    background-color: #1E40AF;
}

QPushButton {
    color: #E2E8F0;
}

/* Group Boxes */

QGroupBox {
    background-color: #17263D;
    border: 1px solid #2B405E;
    border-radius: 10px;
    margin-top: 15px;
    padding: 18px 12px 12px 12px;
    font-weight: bold;
    color: #BFDBFE;
}

QGroupBox::title {
    subcontrol-origin: margin;
    left: 14px;
    padding: 0 7px;
    color: #60A5FA;
}

/* Input Fields */

QLineEdit, QTextEdit, QPlainTextEdit {
    background-color: #101D31;
    color: #F1F5F9;
    border: 1px solid #334B6B;
    border-radius: 7px;
    padding: 9px;
    selection-background-color: #2563EB;
}

QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus {
    border: 1px solid #60A5FA;
    background-color: #14243B;
}

QLineEdit::placeholder, QTextEdit::placeholder {
    color: #71839D;
}

/* Checkboxes */

QCheckBox {
    color: #DCE7F5;
    spacing: 9px;
    padding: 5px;
}

QCheckBox::indicator {
    width: 17px;
    height: 17px;
}

QCheckBox::indicator:unchecked {
    background-color: #101D31;
    border: 1px solid #526985;
    border-radius: 4px;
}

QCheckBox::indicator:checked {
    background-color: #2563EB;
    border: 1px solid #60A5FA;
    border-radius: 4px;
}

/* Lists */

QListWidget {
    background-color: #101D31;
    border: 1px solid #2B405E;
    border-radius: 8px;
    padding: 6px;
    outline: none;
}

QListWidget::item {
    color: #CBD5E1;
    padding: 12px 9px;
    border-radius: 6px;
    margin: 2px;
}

QListWidget::item:hover {
    background-color: #1D304B;
}

QListWidget::item:selected {
    background-color: #1E40AF;
    color: #FFFFFF;
}

/* Scrollbars */

QScrollBar:vertical {
    background-color: #101D31;
    width: 9px;
    margin: 2px;
    border-radius: 4px;
}

QScrollBar::handle:vertical {
    background-color: #405A7C;
    min-height: 25px;
    border-radius: 4px;
}

QScrollBar::handle:vertical:hover {
    background-color: #60A5FA;
}

QScrollBar::add-line:vertical,
QScrollBar::sub-line:vertical {
    height: 0px;
}

/* Splitter */

QSplitter::handle {
    background-color: #263750;
    width: 3px;
}

/* Labels and forms */

QLabel {
    background-color: transparent;
}

QFormLayout {
    color: #CBD5E1;
}
"""
