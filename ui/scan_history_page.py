import json
from pathlib import Path
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QTableWidget, QTableWidgetItem, QTextEdit, QSplitter, QHeaderView,
    QFrame, QComboBox,
)

from ui.styles import APP_STYLE

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCANS_DIR = PROJECT_ROOT / "data" / "scans"


class ScanHistoryPage(QWidget):
    """Combined scan history and scan-results browser."""

    def __init__(self):
        super().__init__()

        self.setStyleSheet(APP_STYLE)

        self.scan_records = []

        self.setup_ui()
        self.load_history()

    # --------------------------------------------------
    # SETUP UI
    # --------------------------------------------------

    def setup_ui(self):

        main_layout = QVBoxLayout(self)

        main_layout.setContentsMargins(
            30, 25, 30, 25
        )

        main_layout.setSpacing(16)

        # --------------------------------------------------
        # HEADER
        # --------------------------------------------------

        header = QHBoxLayout()

        title_area = QVBoxLayout()

        title = QLabel("Scan History")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Review, search and inspect all saved "
            "reconnaissance scan results."
        )
        subtitle.setObjectName("Subtitle")

        title_area.addWidget(title)
        title_area.addWidget(subtitle)

        header.addLayout(title_area)
        header.addStretch()

        refresh_button = QPushButton("↻  Refresh")

        refresh_button.setMinimumHeight(36)

        refresh_button.setCursor(
            Qt.CursorShape.PointingHandCursor
        )

        refresh_button.clicked.connect(
            self.load_history
        )

        header.addWidget(refresh_button)

        main_layout.addLayout(header)

        # --------------------------------------------------
        # SUMMARY CARDS
        # --------------------------------------------------

        cards_layout = QHBoxLayout()
        cards_layout.setSpacing(12)

        self.total_label = self.create_summary_card(
            cards_layout,
            "Total Records",
            "0"
        )

        self.nmap_label = self.create_summary_card(
            cards_layout,
            "Nmap Scans",
            "0"
        )

        self.dns_label = self.create_summary_card(
            cards_layout,
            "DNS Scans",
            "0"
        )

        self.other_label = self.create_summary_card(
            cards_layout,
            "Other Engines",
            "0"
        )

        main_layout.addLayout(cards_layout)

        # --------------------------------------------------
        # SEARCH AND FILTERS
        # --------------------------------------------------

        toolbar = QHBoxLayout()

        self.search_input = QLineEdit()

        self.search_input.setPlaceholderText(
            "Search by target, engine, scan type, "
            "status, date or filename..."
        )

        self.search_input.setMinimumHeight(38)

        self.search_input.textChanged.connect(
            self.apply_filters
        )

        self.engine_filter = QComboBox()

        self.engine_filter.setMinimumHeight(38)

        self.engine_filter.addItems([
            "All Engines",
            "Nmap",
            "DNS",
            "Subfinder",
            "HTTPX",
            "Other",
            "Unknown",
        ])

        self.engine_filter.currentTextChanged.connect(
            self.apply_filters
        )

        self.status_filter = QComboBox()

        self.status_filter.setMinimumHeight(38)

        self.status_filter.addItems([
            "All Statuses",
            "Completed",
            "Check Result",
            "Failed",
            "Invalid / Unreadable",
            "Other",
        ])

        self.status_filter.currentTextChanged.connect(
            self.apply_filters
        )

        toolbar.addWidget(self.search_input, 1)
        toolbar.addWidget(self.engine_filter)
        toolbar.addWidget(self.status_filter)

        main_layout.addLayout(toolbar)

        # --------------------------------------------------
        # MAIN SPLITTER
        # --------------------------------------------------

        splitter = QSplitter(
            Qt.Orientation.Horizontal
        )

        splitter.setChildrenCollapsible(False)

        # --------------------------------------------------
        # TABLE CARD
        # --------------------------------------------------

        table_card = QFrame()
        table_card.setObjectName("ContentCard")

        table_layout = QVBoxLayout(table_card)

        table_layout.setContentsMargins(
            15, 15, 15, 15
        )

        table_layout.setSpacing(10)

        table_title = QLabel("Saved Scan Files")
        table_title.setObjectName("SectionTitle")

        table_layout.addWidget(table_title)

        self.history_table = QTableWidget(0, 6)

        self.history_table.setHorizontalHeaderLabels([
            "Date",
            "Engine",
            "Target",
            "Scan Type",
            "Status",
            "Filename",
        ])

        self.history_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        self.history_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )

        self.history_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        self.history_table.setAlternatingRowColors(True)

        self.history_table.verticalHeader().setVisible(
            False
        )

        self.history_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )

        self.history_table.horizontalHeader().setStretchLastSection(
            True
        )

        self.history_table.itemSelectionChanged.connect(
            self.show_record_details
        )

        table_layout.addWidget(self.history_table)

        # --------------------------------------------------
        # DETAILS CARD
        # --------------------------------------------------

        details_card = QFrame()
        details_card.setObjectName("ContentCard")

        details_layout = QVBoxLayout(details_card)

        details_layout.setContentsMargins(
            15, 15, 15, 15
        )

        details_layout.setSpacing(10)

        details_title = QLabel("Result Details")
        details_title.setObjectName("SectionTitle")

        self.details_text = QTextEdit()

        self.details_text.setReadOnly(True)

        self.details_text.setLineWrapMode(
            QTextEdit.LineWrapMode.NoWrap
        )

        self.details_text.setPlaceholderText(
            "Select a scan record to inspect "
            "its full JSON content."
        )

        details_layout.addWidget(details_title)
        details_layout.addWidget(self.details_text)

        # --------------------------------------------------
        # ADD TO SPLITTER
        # --------------------------------------------------

        splitter.addWidget(table_card)
        splitter.addWidget(details_card)

        splitter.setSizes([1050, 500])

        main_layout.addWidget(splitter, 1)

    # --------------------------------------------------
    # SUMMARY CARD
    # --------------------------------------------------

    def create_summary_card(
        self,
        parent_layout,
        title,
        value
    ):

        card = QFrame()
        card.setObjectName("StatCard")

        layout = QVBoxLayout(card)

        layout.setContentsMargins(
            15, 12, 15, 12
        )

        title_label = QLabel(title)
        title_label.setObjectName("Subtitle")

        value_label = QLabel(value)
        value_label.setObjectName("PageTitle")

        layout.addWidget(title_label)
        layout.addWidget(value_label)

        parent_layout.addWidget(card)

        return value_label

    # --------------------------------------------------
    # DETECT ENGINE
    # --------------------------------------------------

    @staticmethod
    def get_engine(data, filename=""):

        if not isinstance(data, dict):
            return "Unknown"

        explicit = str(
            data.get("engine")
            or data.get("scanner")
            or data.get("tool")
            or data.get("scan_engine")
            or ""
        ).strip()

        if explicit:

            normalized = explicit.lower()

            for name in (
                "nmap",
                "dns",
                "subfinder",
                "httpx"
            ):

                if name in normalized:

                    return (
                        name.upper()
                        if name == "httpx"
                        else name.title()
                    )

            return explicit

        combined = (
            f"{filename} {data.get('mode', '')}"
        ).lower()

        if "httpx" in combined:
            return "HTTPX"

        if "subfinder" in combined:
            return "Subfinder"

        if "nmap" in combined:
            return "Nmap"

        if (
            "dns" in combined
            or (
                "domain" in data
                and "records" in data
            )
        ):
            return "DNS"

        if "subdomains" in data:
            return "Subfinder"

        if (
            "hosts" in data
            or "discovery_success" in data
        ):
            return "Nmap"

        if (
            "results" in data
            and (
                "probed_count" in data
                or "authorized_targets" in data
            )
        ):
            return "HTTPX"

        return "Other"

    # --------------------------------------------------
    # GET TARGET
    # --------------------------------------------------

    @staticmethod
    def get_target(data):

        if not isinstance(data, dict):
            return "Unknown"

        for key in (
            "domain",
            "target",
            "url",
            "host",
            "hostname",
            "input",
            "ip",
        ):

            value = data.get(key)

            if (
                isinstance(value, str)
                and value.strip()
            ):
                return value.strip()

        targets = data.get("targets")

        if isinstance(targets, list) and targets:

            return ", ".join(
                map(str, targets[:3])
            )

        subdomains = data.get("subdomains")

        if isinstance(subdomains, list) and subdomains:
            return str(subdomains[0])

        return "Unknown"

    # --------------------------------------------------
    # GET SCAN TYPE
    # --------------------------------------------------

    @staticmethod
    def get_scan_type(data, engine):

        if not isinstance(data, dict):
            return "Unknown"

        value = (
            data.get("scan_type")
            or data.get("type")
            or data.get("operation")
            or data.get("mode")
        )

        if value:

            return str(value).replace(
                "_", " "
            ).title()

        return {
            "Nmap": "Nmap Scan",
            "DNS": "DNS Discovery",
            "Subfinder": "Subdomain Discovery",
            "HTTPX": "HTTP Probing",
            "Other": "Recon Scan",
        }.get(engine, "Unknown")

    # --------------------------------------------------
    # GET STATUS
    # --------------------------------------------------

    @staticmethod
    def get_status(record):

        if not record["valid"]:
            return "Invalid / Unreadable"

        data = record["data"]

        explicit = (
            data.get("status")
            or data.get("scan_status")
        )

        if explicit:
            return str(explicit)

        engine = record["engine"]

        if data.get("error"):
            return "Failed"

        if engine == "DNS":

            records = data.get("records", {})

            if isinstance(records, dict) and any(
                isinstance(v, dict)
                and v.get("success") is True
                for v in records.values()
            ):
                return "Completed"

            return "No successful records"

        if engine == "Nmap":

            return (
                "Completed"
                if (
                    data.get("discovery_success") is True
                    or data.get("success") is True
                )
                else "Completed / Check Result"
            )

        if engine in ("Subfinder", "HTTPX"):
            return "Completed"

        return str(
            data.get("result")
            or "Completed"
        )

    # --------------------------------------------------
    # GET DATE
    # --------------------------------------------------

    @staticmethod
    def get_date(record):

        data = record["data"]

        timestamp = (
            data.get("timestamp")
            or data.get("created_at")
            or data.get("scan_time")
            or data.get("started_at")
        )

        if timestamp is not None:

            try:

                if isinstance(timestamp, (int, float)):

                    return datetime.fromtimestamp(
                        timestamp
                    ).astimezone().strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )

                parsed = datetime.fromisoformat(
                    str(timestamp).replace(
                        "Z", "+00:00"
                    )
                )

                return parsed.astimezone().strftime(
                    "%Y-%m-%d %H:%M:%S"
                )

            except (
                ValueError,
                TypeError,
                OSError,
                OverflowError,
            ):
                pass

        return datetime.fromtimestamp(
            record["modified"]
        ).astimezone().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

    # --------------------------------------------------
    # READ HISTORY FILES
    # --------------------------------------------------

    def read_history_files(self):

        records = []

        SCANS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        files = sorted(
            SCANS_DIR.glob("*.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )

        for file_path in files:

            try:

                modified = file_path.stat().st_mtime

                with file_path.open(
                    "r",
                    encoding="utf-8"
                ) as file:

                    data = json.load(file)

                if not isinstance(data, dict):
                    data = {"raw_data": data}

                record = {
                    "filename": file_path.name,
                    "path": str(file_path),
                    "modified": modified,
                    "data": data,
                    "valid": True,
                }

            except (
                OSError,
                json.JSONDecodeError,
                UnicodeDecodeError,
            ) as error:

                try:
                    modified = file_path.stat().st_mtime

                except OSError:
                    continue

                record = {
                    "filename": file_path.name,
                    "path": str(file_path),
                    "modified": modified,
                    "data": {
                        "error": str(error)
                    },
                    "valid": False,
                    "error": str(error),
                }

            record["engine"] = self.get_engine(
                record["data"],
                record["filename"]
            )

            record["target"] = self.get_target(
                record["data"]
            )

            record["scan_type"] = self.get_scan_type(
                record["data"],
                record["engine"]
            )

            record["status"] = self.get_status(
                record
            )

            record["date"] = self.get_date(
                record
            )

            records.append(record)

        return records

    # --------------------------------------------------
    # UPDATE SUMMARY
    # --------------------------------------------------

    def update_summary(self):

        total = len(self.scan_records)

        nmap = sum(
            1 for r in self.scan_records
            if r["engine"].lower() == "nmap"
        )

        dns = sum(
            1 for r in self.scan_records
            if r["engine"].lower() == "dns"
        )

        other = total - nmap - dns

        self.total_label.setText(str(total))
        self.nmap_label.setText(str(nmap))
        self.dns_label.setText(str(dns))
        self.other_label.setText(str(other))

    # --------------------------------------------------
    # LOAD HISTORY
    # --------------------------------------------------

    def load_history(self):

        self.scan_records = self.read_history_files()

        self.update_summary()

        self.search_input.blockSignals(True)
        self.search_input.clear()
        self.search_input.blockSignals(False)

        self.engine_filter.blockSignals(True)
        self.engine_filter.setCurrentIndex(0)
        self.engine_filter.blockSignals(False)

        self.status_filter.blockSignals(True)
        self.status_filter.setCurrentIndex(0)
        self.status_filter.blockSignals(False)

        self.populate_table(
            self.scan_records
        )

        self.details_text.clear()

    # --------------------------------------------------
    # APPLY FILTERS
    # --------------------------------------------------

    def apply_filters(self, *_):

        query = self.search_input.text().strip().lower()

        engine_choice = self.engine_filter.currentText()

        status_choice = self.status_filter.currentText()

        filtered = []

        for record in self.scan_records:

            if (
                engine_choice != "All Engines"
                and record["engine"] != engine_choice
            ):
                continue

            if status_choice != "All Statuses":

                status = record["status"]

                if status_choice == "Other":

                    if status in (
                        "Completed",
                        "Check Result",
                        "Failed",
                        "Invalid / Unreadable",
                    ):
                        continue

                elif status_choice == "Check Result":

                    if (
                        "Check Result" not in status
                        and "No successful" not in status
                    ):
                        continue

                elif status != status_choice:
                    continue

            searchable = " ".join([
                record["filename"],
                record["path"],
                record["engine"],
                record["target"],
                record["scan_type"],
                record["status"],
                record["date"],
                record.get("error", ""),
            ]).lower()

            if query and query not in searchable:
                continue

            filtered.append(record)

        self.populate_table(filtered)

    # --------------------------------------------------
    # POPULATE TABLE
    # --------------------------------------------------

    def populate_table(self, records):

        self.history_table.setRowCount(0)

        for record in records:

            row = self.history_table.rowCount()

            self.history_table.insertRow(row)

            values = [
                record["date"],
                record["engine"],
                record["target"],
                record["scan_type"],
                record["status"],
                record["filename"],
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(str(value))

                item.setToolTip(str(value))

                if column == 0:

                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        record
                    )

                self.history_table.setItem(
                    row,
                    column,
                    item
                )

    # --------------------------------------------------
    # SHOW RECORD DETAILS
    # --------------------------------------------------

    def show_record_details(self):

        row = self.history_table.currentRow()

        if row < 0:
            return

        item = self.history_table.item(row, 0)

        if item is None:
            return

        record = item.data(
            Qt.ItemDataRole.UserRole
        )

        if not record:
            return

        details = {
            "filename": record["filename"],
            "file_path": record["path"],
            "date": record["date"],
            "engine": record["engine"],
            "target": record["target"],
            "scan_type": record["scan_type"],
            "status": record["status"],
            "file_error": record.get("error"),
            "result": record["data"],
        }

        self.details_text.setPlainText(
            json.dumps(
                details,
                indent=4,
                ensure_ascii=False
            )
        )