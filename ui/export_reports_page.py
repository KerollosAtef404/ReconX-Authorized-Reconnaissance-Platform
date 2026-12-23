
import json
import csv

from pathlib import Path
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QComboBox,
    QButtonGroup,
    QLineEdit,
    QGroupBox,
    QFileDialog,
    QMessageBox,
)

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
)


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCANS_DIR = PROJECT_ROOT / "data" / "scans"


class ExportReportsPage(QWidget):

    def __init__(self):
        super().__init__()

        self.scan_records = []

        self.setup_ui()
        self.load_scans()

    # --------------------------------------------------
    # UI
    # --------------------------------------------------

    def setup_ui(self):

        main_layout = QVBoxLayout(self)

        main_layout.setContentsMargins(
            30, 25, 30, 25
        )

        main_layout.setSpacing(20)

        # --------------------------------------------------
        # HEADER
        # --------------------------------------------------

        title = QLabel("Export Reports")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Export reconnaissance scan results into professional reports."
        )

        subtitle.setObjectName("Subtitle")

        main_layout.addWidget(title)
        main_layout.addWidget(subtitle)

        # --------------------------------------------------
        # EXPORT CONFIGURATION
        # --------------------------------------------------

        config_group = QGroupBox("Export Configuration")

        config_layout = QVBoxLayout(config_group)

        config_layout.setContentsMargins(
            22, 25, 22, 22
        )

        config_layout.setSpacing(18)

        # --------------------------------------------------
        # SELECT SCAN
        # --------------------------------------------------

        scan_label = QLabel("Select Scan")

        self.scan_combo = QComboBox()

        self.scan_combo.setMinimumHeight(44)

        self.scan_combo.setCursor(
            Qt.CursorShape.PointingHandCursor
        )

        self.scan_combo.currentIndexChanged.connect(
            self.update_selection
        )

        config_layout.addWidget(scan_label)
        config_layout.addWidget(self.scan_combo)

        # --------------------------------------------------
        # EXPORT FORMAT BUTTONS
        # --------------------------------------------------

        format_label = QLabel("Export Format")

        format_buttons_layout = QHBoxLayout()
        format_buttons_layout.setSpacing(12)

        self.format_group = QButtonGroup(self)
        self.format_group.setExclusive(True)

        self.format_buttons = {}

        for format_name in ["PDF", "CSV", "JSON"]:

            button = QPushButton(format_name)

            button.setCheckable(True)
            button.setMinimumHeight(48)

            button.setCursor(
                Qt.CursorShape.PointingHandCursor
            )

            button.setStyleSheet("""
                QPushButton {
                    background-color: #0F1B30;
                    color: #CBD5E1;
                    border: 1px solid #365071;
                    border-radius: 8px;
                    padding: 10px;
                    font-size: 14px;
                    font-weight: 600;
                }

                QPushButton:hover {
                    background-color: #1E3A5F;
                    border-color: #4B8FE8;
                }

                QPushButton:checked {
                    background-color: #2563EB;
                    color: white;
                    border: 2px solid #60A5FA;
                }
            """)

            self.format_group.addButton(button)

            self.format_buttons[format_name] = button

            format_buttons_layout.addWidget(
                button,
                1
            )

        # Default format

        self.format_buttons["PDF"].setChecked(True)

        config_layout.addWidget(format_label)

        config_layout.addLayout(
            format_buttons_layout
        )

        # --------------------------------------------------
        # OUTPUT LOCATION
        # --------------------------------------------------

        path_label = QLabel("Output Location")

        path_layout = QHBoxLayout()
        path_layout.setSpacing(12)

        self.path_input = QLineEdit()

        self.path_input.setReadOnly(True)

        self.path_input.setPlaceholderText(
            "Choose where to save the report..."
        )

        self.path_input.setMinimumHeight(44)

        browse_button = QPushButton("Browse")

        browse_button.setMinimumSize(
            100, 44
        )

        browse_button.clicked.connect(
            self.browse_location
        )

        path_layout.addWidget(
            self.path_input,
            1
        )

        path_layout.addWidget(
            browse_button
        )

        config_layout.addWidget(path_label)

        config_layout.addLayout(
            path_layout
        )

        main_layout.addWidget(
            config_group,
            3
        )

        # --------------------------------------------------
        # SELECTED SCAN INFORMATION
        # --------------------------------------------------

        info_group = QGroupBox(
            "Selected Scan Information"
        )

        info_layout = QVBoxLayout(info_group)

        info_layout.setContentsMargins(
            22, 22, 22, 22
        )

        info_layout.setSpacing(12)

        self.scan_info = QLabel(
            "Select a scan to view its information."
        )

        self.scan_info.setWordWrap(True)

        self.scan_info.setObjectName("Subtitle")

        self.scan_info.setAlignment(
            Qt.AlignmentFlag.AlignVCenter
        )

        info_layout.addWidget(
            self.scan_info,
            1
        )

        main_layout.addWidget(
            info_group,
            2
        )

        # --------------------------------------------------
        # BOTTOM ACTIONS
        # --------------------------------------------------

        buttons_layout = QHBoxLayout()

        buttons_layout.setSpacing(12)

        refresh_button = QPushButton(
            "↻  Refresh Scans"
        )

        refresh_button.setMinimumHeight(44)

        refresh_button.clicked.connect(
            self.load_scans
        )

        self.export_button = QPushButton(
            "Export Report  →"
        )

        self.export_button.setMinimumHeight(44)

        self.export_button.setMinimumWidth(150)

        self.export_button.clicked.connect(
            self.export_report
        )

        buttons_layout.addWidget(
            refresh_button
        )

        buttons_layout.addStretch()

        buttons_layout.addWidget(
            self.export_button
        )

        main_layout.addLayout(
            buttons_layout
        )

    # --------------------------------------------------
    # GET SELECTED FORMAT
    # --------------------------------------------------

    def get_selected_format(self):

        for format_name, button in self.format_buttons.items():

            if button.isChecked():
                return format_name

        return "PDF"

    # --------------------------------------------------
    # DATA HELPERS
    # --------------------------------------------------

    def get_engine(self, data):

        if "domain" in data:
            return "DNS"

        if "target" in data or "hosts" in data:
            return "Nmap"

        return "Unknown"

    def get_target(self, data):

        return str(
            data.get("domain")
            or data.get("target")
            or data.get("ip")
            or data.get("hostname")
            or "Unknown"
        )

    def get_date(self, data, file_path):

        timestamp = (
            data.get("timestamp")
            or data.get("created_at")
            or data.get("scan_time")
        )

        if timestamp:

            try:

                if isinstance(timestamp, (int, float)):

                    return datetime.fromtimestamp(
                        timestamp
                    ).strftime("%Y-%m-%d %H:%M:%S")

                return str(timestamp).replace(
                    "T", " "
                )[:19]

            except (ValueError, TypeError, OSError):
                pass

        return datetime.fromtimestamp(
            file_path.stat().st_mtime
        ).strftime("%Y-%m-%d %H:%M:%S")

    # --------------------------------------------------
    # LOAD SCANS
    # --------------------------------------------------

    def load_scans(self):

        SCANS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        self.scan_records = []

        for file_path in SCANS_DIR.glob("*.json"):

            try:

                with file_path.open(
                    "r",
                    encoding="utf-8"
                ) as file:

                    data = json.load(file)

                if not isinstance(data, dict):
                    continue

                self.scan_records.append({
                    "filename": file_path.name,
                    "path": file_path,
                    "data": data,
                })

            except (OSError, json.JSONDecodeError):
                continue

        self.scan_records.sort(
            key=lambda record: record["path"].stat().st_mtime,
            reverse=True
        )

        previous_selection = (
            self.scan_combo.currentText()
        )

        self.scan_combo.blockSignals(True)

        self.scan_combo.clear()

        self.scan_combo.addItem("All Scans")

        for record in self.scan_records:

            self.scan_combo.addItem(
                record["filename"]
            )

        previous_index = self.scan_combo.findText(
            previous_selection
        )

        if previous_index >= 0:

            self.scan_combo.setCurrentIndex(
                previous_index
            )

        else:

            self.scan_combo.setCurrentIndex(0)

        self.scan_combo.blockSignals(False)

        self.update_selection()

    # --------------------------------------------------
    # SELECTION
    # --------------------------------------------------

    def update_selection(self):

        index = self.scan_combo.currentIndex()

        if index <= 0:

            self.scan_info.setText(
                f"Selection: All Scans\n"
                f"Available scan files: {len(self.scan_records)}"
            )

            return

        record_index = index - 1

        if record_index >= len(self.scan_records):
            return

        record = self.scan_records[record_index]

        data = record["data"]

        info = (
            f"Selection: {record['filename']}\n\n"
            f"Filename: {record['filename']}\n"
            f"Engine: {self.get_engine(data)}\n"
            f"Target: {self.get_target(data)}\n"
            f"Date: {self.get_date(data, record['path'])}"
        )

        self.scan_info.setText(info)

    # --------------------------------------------------
    # BROWSE LOCATION
    # --------------------------------------------------

    def browse_location(self):

        selected_format = (
            self.get_selected_format().lower()
        )

        extension = selected_format

        default_name = (
            f"ReconX_Report.{extension}"
        )

        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save ReconX Report",
            str(PROJECT_ROOT / default_name),
            (
                f"{selected_format.upper()} "
                f"Files (*.{extension})"
            )
        )

        if file_path:

            if not file_path.lower().endswith(
                f".{extension}"
            ):

                file_path += f".{extension}"

            self.path_input.setText(file_path)

    # --------------------------------------------------
    # EXPORT DISPATCHER
    # --------------------------------------------------

    def export_report(self):

        if not self.scan_records:

            QMessageBox.warning(
                self,
                "No Scan Data",
                "There are no scan files available to export."
            )

            return

        output_path = self.path_input.text().strip()

        if not output_path:

            QMessageBox.warning(
                self,
                "Missing Location",
                "Please choose an output location first."
            )

            return

        selected_index = (
            self.scan_combo.currentIndex()
        )

        if selected_index == 0:

            records = self.scan_records

        else:

            record_index = selected_index - 1

            if record_index >= len(self.scan_records):
                return

            records = [
                self.scan_records[record_index]
            ]

        export_format = self.get_selected_format()

        expected_extension = (
            f".{export_format.lower()}"
        )

        if not output_path.lower().endswith(
            expected_extension
        ):

            QMessageBox.warning(
                self,
                "Format Mismatch",
                (
                    f"The selected format is {export_format}.\n\n"
                    f"Please choose an output file ending with "
                    f"{expected_extension}"
                )
            )

            return

        try:

            if export_format == "JSON":

                self.export_json(
                    records,
                    output_path
                )

            elif export_format == "CSV":

                self.export_csv(
                    records,
                    output_path
                )

            elif export_format == "PDF":

                self.export_pdf(
                    records,
                    output_path
                )

            QMessageBox.information(
                self,
                "Export Successful",
                (
                    "Report exported successfully:\n\n"
                    f"{output_path}"
                )
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Export Failed",
                f"Could not export report:\n\n{error}"
            )

    # --------------------------------------------------
    # JSON EXPORT
    # --------------------------------------------------

    def export_json(self, records, output_path):

        report = []

        for record in records:

            report.append({
                "filename": record["filename"],
                "engine": self.get_engine(record["data"]),
                "target": self.get_target(record["data"]),
                "data": record["data"],
            })

        with open(
            output_path,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False
            )

    # --------------------------------------------------
    # CSV EXPORT
    # --------------------------------------------------

    def export_csv(self, records, output_path):

        with open(
            output_path,
            "w",
            newline="",
            encoding="utf-8-sig"
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                "Filename",
                "Engine",
                "Target",
                "Date",
                "Scan Data JSON",
            ])

            for record in records:

                data = record["data"]

                writer.writerow([
                    record["filename"],
                    self.get_engine(data),
                    self.get_target(data),
                    self.get_date(
                        data,
                        record["path"]
                    ),
                    json.dumps(
                        data,
                        ensure_ascii=False
                    ),
                ])

    # --------------------------------------------------
    # PDF EXPORT
    # --------------------------------------------------

    def export_pdf(self, records, output_path):

        document = SimpleDocTemplate(
            output_path,
            pagesize=landscape(A4),
            rightMargin=30,
            leftMargin=30,
            topMargin=35,
            bottomMargin=35,
        )

        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            "ReportTitle",
            parent=styles["Title"],
            alignment=TA_CENTER,
            textColor=colors.HexColor("#17365D"),
            fontSize=22,
            spaceAfter=12,
        )

        heading_style = ParagraphStyle(
            "SectionHeading",
            parent=styles["Heading2"],
            textColor=colors.HexColor("#1F4E78"),
            spaceBefore=12,
            spaceAfter=8,
        )

        normal_style = styles["BodyText"]

        story = []

        story.append(
            Paragraph(
                "ReconX Scan Report",
                title_style
            )
        )

        story.append(
            Paragraph(
                (
                    "Generated: "
                    f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
                ),
                normal_style
            )
        )

        story.append(
            Spacer(1, 18)
        )

        summary_data = [
            [
                "Filename",
                "Engine",
                "Target",
                "Date"
            ],
        ]

        for record in records:

            data = record["data"]

            summary_data.append([
                record["filename"],
                self.get_engine(data),
                self.get_target(data),
                self.get_date(
                    data,
                    record["path"]
                ),
            ])

        summary_table = Table(
            summary_data,
            repeatRows=1,
        )

        summary_table.setStyle(
            TableStyle([
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#17365D")
                ),
                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.white
                ),
                (
                    "FONTNAME",
                    (0, 0),
                    (-1, 0),
                    "Helvetica-Bold"
                ),
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.5,
                    colors.grey
                ),
                (
                    "ROWBACKGROUNDS",
                    (0, 1),
                    (-1, -1),
                    [
                        colors.white,
                        colors.HexColor("#EAF0F6")
                    ]
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "TOP"
                ),
                (
                    "FONTSIZE",
                    (0, 0),
                    (-1, -1),
                    8
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    6
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    6
                ),
            ])
        )

        story.append(
            Paragraph(
                "Scan Summary",
                heading_style
            )
        )

        story.append(summary_table)

        for index, record in enumerate(
            records,
            start=1
        ):

            data = record["data"]

            story.append(PageBreak())

            story.append(
                Paragraph(
                    f"Scan Details - {index}",
                    heading_style
                )
            )

            details = [
                ["Property", "Value"],
                ["Filename", record["filename"]],
                ["Engine", self.get_engine(data)],
                ["Target", self.get_target(data)],
                [
                    "Date",
                    self.get_date(
                        data,
                        record["path"]
                    )
                ],
            ]

            details_table = Table(
                details,
                colWidths=[120, 550],
            )

            details_table.setStyle(
                TableStyle([
                    (
                        "BACKGROUND",
                        (0, 0),
                        (-1, 0),
                        colors.HexColor("#17365D")
                    ),
                    (
                        "TEXTCOLOR",
                        (0, 0),
                        (-1, 0),
                        colors.white
                    ),
                    (
                        "GRID",
                        (0, 0),
                        (-1, -1),
                        0.5,
                        colors.grey
                    ),
                    (
                        "VALIGN",
                        (0, 0),
                        (-1, -1),
                        "TOP"
                    ),
                    (
                        "FONTSIZE",
                        (0, 0),
                        (-1, -1),
                        8
                    ),
                    (
                        "ROWBACKGROUNDS",
                        (0, 1),
                        (-1, -1),
                        [
                            colors.white,
                            colors.HexColor("#EAF0F6")
                        ]
                    ),
                ])
            )

            story.append(details_table)

            story.append(
                Spacer(1, 16)
            )

            story.append(
                Paragraph(
                    "Raw Scan Data",
                    heading_style
                )
            )

            raw_json = json.dumps(
                data,
                indent=2,
                ensure_ascii=False
            )

            for line in raw_json.splitlines():

                safe_line = (
                    line.replace("&", "&amp;")
                    .replace("<", "&lt;")
                    .replace(">", "&gt;")
                    .replace(" ", "&nbsp;")
                )

                story.append(
                    Paragraph(
                        safe_line,
                        ParagraphStyle(
                            "RawLine",
                            parent=normal_style,
                            fontName="Courier",
                            fontSize=6,
                            leading=8,
                            wordWrap="CJK",
                        )
                    )
                )

        document.build(story)
