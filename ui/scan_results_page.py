
import json

from pathlib import Path
from datetime import datetime

from PySide6.QtWidgets import (
    QWidget,
    QFrame,
    QLabel,
    QPushButton,
    QLineEdit,
    QTextEdit,
    QVBoxLayout,
    QHBoxLayout,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QSplitter,
)

from PySide6.QtCore import Qt

from ui.styles import APP_STYLE


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCANS_DIR = PROJECT_ROOT / "data" / "scans"


class ScanResultsPage(QWidget):

    def __init__(self):
        super().__init__()

        self.setStyleSheet(APP_STYLE)

        self.scan_records = []

        self.results_table = None
        self.details_view = None
        self.search_input = None
        self.results_count = None

        self.setup_ui()
        self.load_results()

    # --------------------------------------------------
    # MAIN UI
    # --------------------------------------------------

    def setup_ui(self):

        main_layout = QVBoxLayout(self)

        main_layout.setContentsMargins(30, 25, 30, 25)
        main_layout.setSpacing(18)

        # Header

        header = QHBoxLayout()

        title_area = QVBoxLayout()

        title = QLabel("Scan Results")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Browse, search and inspect your reconnaissance results."
        )
        subtitle.setObjectName("Subtitle")

        title_area.addWidget(title)
        title_area.addWidget(subtitle)

        header.addLayout(title_area)
        header.addStretch()

        self.refresh_button = QPushButton("↻  Refresh")

        self.refresh_button.setCursor(
            Qt.CursorShape.PointingHandCursor
        )

        self.refresh_button.clicked.connect(
            self.load_results
        )

        header.addWidget(self.refresh_button)

        main_layout.addLayout(header)

        # Search and count

        search_layout = QHBoxLayout()

        self.search_input = QLineEdit()

        self.search_input.setPlaceholderText(
            "Search by target, engine, scan type or filename..."
        )

        self.search_input.textChanged.connect(
            self.filter_results
        )

        search_layout.addWidget(self.search_input, 1)

        self.results_count = QLabel("0 Results")
        self.results_count.setObjectName("Subtitle")

        search_layout.addWidget(self.results_count)

        main_layout.addLayout(search_layout)

        # Main splitter

        splitter = QSplitter(Qt.Orientation.Horizontal)

        splitter.setChildrenCollapsible(False)

        # Left: Results Table

        results_card = QFrame()
        results_card.setObjectName("ContentCard")

        results_layout = QVBoxLayout(results_card)

        results_layout.setContentsMargins(15, 15, 15, 15)
        results_layout.setSpacing(12)

        results_title = QLabel("Saved Scan Files")
        results_title.setObjectName("SectionTitle")

        results_layout.addWidget(results_title)

        self.results_table = QTableWidget(0, 5)

        self.results_table.setHorizontalHeaderLabels([
            "Engine",
            "Target",
            "Scan Type",
            "Date",
            "Status",
        ])

        self.results_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        self.results_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        self.results_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )

        self.results_table.verticalHeader().setVisible(False)

        self.results_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        self.results_table.setVerticalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )

        self.results_table.setAlternatingRowColors(True)

        self.results_table.itemSelectionChanged.connect(
            self.show_selected_result
        )

        results_layout.addWidget(self.results_table)

        # Right: Details

        details_card = QFrame()
        details_card.setObjectName("ContentCard")

        details_layout = QVBoxLayout(details_card)

        details_layout.setContentsMargins(15, 15, 15, 15)
        details_layout.setSpacing(12)

        details_title = QLabel("Result Details")
        details_title.setObjectName("SectionTitle")

        details_layout.addWidget(details_title)

        self.details_view = QTextEdit()

        self.details_view.setReadOnly(True)

        self.details_view.setPlaceholderText(
            "Select a scan result to inspect its details."
        )

        self.details_view.setLineWrapMode(
            QTextEdit.LineWrapMode.NoWrap
        )

        details_layout.addWidget(self.details_view)

        splitter.addWidget(results_card)
        splitter.addWidget(details_card)

        splitter.setSizes([650, 550])

        main_layout.addWidget(splitter, 1)

    # --------------------------------------------------
    # READ ALL JSON FILES
    # --------------------------------------------------

    def read_scan_files(self):

        records = []

        SCANS_DIR.mkdir(parents=True, exist_ok=True)

        for file_path in sorted(
            SCANS_DIR.glob("*.json"),
            key=lambda path: path.stat().st_mtime,
            reverse=True
        ):

            record = {
                "file_name": file_path.name,
                "file_path": str(file_path),
                "data": None,
                "error": None,
            }

            try:

                with file_path.open(
                    "r",
                    encoding="utf-8"
                ) as file:

                    data = json.load(file)

                if not isinstance(data, dict):

                    record["error"] = (
                        "JSON file does not contain an object."
                    )

                else:

                    record["data"] = data

            except json.JSONDecodeError as error:

                record["error"] = (
                    f"Invalid JSON: {error}"
                )

            except OSError as error:

                record["error"] = (
                    f"File read error: {error}"
                )

            records.append(record)

        return records

    # --------------------------------------------------
    # ENGINE DETECTION
    # --------------------------------------------------

    @staticmethod
    def get_engine(data):

        if not isinstance(data, dict):
            return "Unknown"

        if "domain" in data:
            return "DNS"

        if "target" in data or "hosts" in data:
            return "Nmap"

        return "Unknown"

    # --------------------------------------------------
    # TARGET
    # --------------------------------------------------

    @staticmethod
    def get_target(data):

        if not isinstance(data, dict):
            return "Unknown"

        return str(
            data.get("domain")
            or data.get("target")
            or "Unknown"
        )

    # --------------------------------------------------
    # SCAN TYPE
    # --------------------------------------------------

    @staticmethod
    def get_scan_type(data):

        if not isinstance(data, dict):
            return "Unknown"

        if "domain" in data:
            return "DNS Discovery"

        mode = data.get("mode")

        if mode:
            return str(mode).replace(
                "_", " "
            ).title()

        return "Nmap Scan" if (
            "target" in data or "hosts" in data
        ) else "Unknown"

    # --------------------------------------------------
    # STATUS
    # --------------------------------------------------

    @staticmethod
    def get_status(record):

        if record["error"]:
            return "Invalid / Unreadable"

        data = record["data"]

        engine = ScanResultsPage.get_engine(data)

        if engine == "DNS":

            records = data.get("records", {})

            successful = any(
                isinstance(item, dict)
                and item.get("success") is True
                for item in records.values()
            )

            return (
                "Completed"
                if successful
                else "No successful records"
            )

        if engine == "Nmap":

            if data.get("discovery_success") is True:
                return "Completed"

            return "Completed / Check Result"

        return "Unknown"

    # --------------------------------------------------
    # TIMESTAMP
    # --------------------------------------------------

    @staticmethod
    def format_timestamp(timestamp):

        if not timestamp:
            return "Unknown"

        try:

            parsed = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )

            return parsed.astimezone().strftime(
                "%Y-%m-%d %H:%M"
            )

        except (ValueError, TypeError, AttributeError):
            return "Unknown"

    # --------------------------------------------------
    # LOAD RESULTS
    # --------------------------------------------------

    def load_results(self):

        self.scan_records = self.read_scan_files()

        self.search_input.clear()

        self.populate_table(self.scan_records)

        self.details_view.clear()

        self.details_view.setPlaceholderText(
            "Select a scan result to inspect its details."
        )

    # --------------------------------------------------
    # POPULATE TABLE
    # --------------------------------------------------

    def populate_table(self, records):

        self.results_table.setRowCount(0)

        for record in records:

            data = record["data"]

            if record["error"]:

                engine = "Unknown"
                target = record["file_name"]
                scan_type = "Unreadable File"
                date = "Unknown"

            else:

                engine = self.get_engine(data)

                target = self.get_target(data)

                scan_type = self.get_scan_type(data)

                date = self.format_timestamp(
                    data.get("timestamp")
                )

            status = self.get_status(record)

            row = self.results_table.rowCount()

            self.results_table.insertRow(row)

            values = [
                engine,
                target,
                scan_type,
                date,
                status,
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(str(value))

                item.setTextAlignment(
                    Qt.AlignmentFlag.AlignCenter
                )

                self.results_table.setItem(
                    row,
                    column,
                    item
                )

            # Store the actual file name on the first cell

            self.results_table.item(
                row, 0
            ).setData(
                Qt.ItemDataRole.UserRole,
                record["file_name"]
            )

        self.results_count.setText(
            f"{len(records)} Results"
        )

    # --------------------------------------------------
    # SEARCH
    # --------------------------------------------------

    def filter_results(self, search_text):

        query = search_text.strip().lower()

        if not query:

            filtered = self.scan_records

        else:

            filtered = []

            for record in self.scan_records:

                data = record["data"]

                searchable = [
                    record["file_name"],
                    record["file_path"],
                ]

                if isinstance(data, dict):

                    searchable.extend([
                        self.get_engine(data),
                        self.get_target(data),
                        self.get_scan_type(data),
                    ])

                searchable.append(
                    record["error"] or ""
                )

                if any(
                    query in str(value).lower()
                    for value in searchable
                ):

                    filtered.append(record)

        self.populate_table(filtered)

        self.details_view.clear()

    # --------------------------------------------------
    # SHOW SELECTED RESULT
    # --------------------------------------------------

    def show_selected_result(self):

        row = self.results_table.currentRow()

        if row < 0:
            return

        item = self.results_table.item(row, 0)

        if item is None:
            return

        file_name = item.data(
            Qt.ItemDataRole.UserRole
        )

        record = next(
            (
                item for item in self.scan_records
                if item["file_name"] == file_name
            ),
            None
        )

        if record is None:
            return

        details = []

        details.append("RECONX SCAN RESULT")
        details.append("=" * 65)

        details.append(
            f"File Name: {record['file_name']}"
        )

        details.append(
            f"File Path: {record['file_path']}"
        )

        details.append("")

        if record["error"]:

            details.append("FILE ERROR")
            details.append("-" * 65)
            details.append(record["error"])

        else:

            details.append("JSON CONTENT")
            details.append("-" * 65)

            details.append(
                json.dumps(
                    record["data"],
                    indent=4,
                    ensure_ascii=False
                )
            )

        self.details_view.setPlainText(
            "\n".join(details)
        )
