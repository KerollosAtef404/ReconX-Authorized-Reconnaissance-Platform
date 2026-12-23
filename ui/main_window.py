
import json

from pathlib import Path
from datetime import datetime

from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QFrame,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QStackedWidget,
    QScrollArea,
    QProgressBar,
)

from PySide6.QtCore import Qt

from ui.styles import APP_STYLE
from ui.targets_page import TargetsPage
from ui.scope_manager_page import ScopeManagerPage
from ui.recon_modules_page import ReconModulesPage
from ui.scan_history_page import ScanHistoryPage
from ui.export_reports_page import ExportReportsPage


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCANS_DIR = PROJECT_ROOT / "data" / "scans"


class MainWindow(QMainWindow):

    def __init__(self):
        super().__init__()

        self.setWindowTitle("ReconX | Reconnaissance Framework")
        self.resize(1250, 780)
        self.setMinimumSize(1050, 650)

        self.setStyleSheet(APP_STYLE)

        self.nav_buttons = []

        self.recon_modules_page = None
        self.scope_manager_page = None
        self.scan_history_page = None
        self.export_reports_page = None

        self.dashboard_values = {}
        self.engine_bars = {}
        self.engine_counts = {}

        self.targets_layout = None
        self.recent_layout = None
        self.system_status = None

        self.setup_ui()

    # --------------------------------------------------
    # MAIN UI
    # --------------------------------------------------

    def setup_ui(self):

        central = QWidget()
        self.setCentralWidget(central)

        main_layout = QHBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # Sidebar

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(245)

        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(18, 25, 18, 20)
        sidebar_layout.setSpacing(10)

        logo = QLabel("ReconX")
        logo.setObjectName("Logo")
        sidebar_layout.addWidget(logo)

        tagline = QLabel("Reconnaissance Platform")
        tagline.setObjectName("Subtitle")
        sidebar_layout.addWidget(tagline)

        sidebar_layout.addSpacing(30)

        navigation = [
            ("Dashboard", 0),
            ("Targets & Scope", 1),
            ("Scope Manager", 2),
            ("Recon Modules", 3),
            ("Scan History", 4),
            ("Export Reports", 5),
        ]

        for name, index in navigation:

            button = QPushButton(name)
            button.setObjectName("NavButton")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)

            button.clicked.connect(
                lambda checked=False, i=index: self.change_page(i)
            )

            sidebar_layout.addWidget(button)
            self.nav_buttons.append(button)

        sidebar_layout.addStretch()

        version = QLabel("ReconX v1.0.0")
        version.setObjectName("Subtitle")
        sidebar_layout.addWidget(version)

        # Main Pages

        self.pages = QStackedWidget()

        self.dashboard_page = self.create_dashboard()
        self.pages.addWidget(self.dashboard_page)

        self.pages.addWidget(TargetsPage())

        self.scope_manager_page = ScopeManagerPage()
        self.pages.addWidget(self.scope_manager_page)

        self.recon_modules_page = ReconModulesPage()
        self.pages.addWidget(self.recon_modules_page)

        self.scan_history_page = ScanHistoryPage()
        self.pages.addWidget(self.scan_history_page)

        self.export_reports_page = ExportReportsPage()
        self.pages.addWidget(self.export_reports_page)

        main_layout.addWidget(sidebar)
        main_layout.addWidget(self.pages, 1)

        self.change_page(0)

    # --------------------------------------------------
    # DASHBOARD
    # --------------------------------------------------

    def create_dashboard(self):

        page = QWidget()

        page_layout = QVBoxLayout(page)
        page_layout.setContentsMargins(0, 0, 0, 0)
        page_layout.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )

        content = QWidget()

        layout = QVBoxLayout(content)
        layout.setContentsMargins(30, 25, 30, 30)
        layout.setSpacing(20)

        # ---------------- HEADER ----------------

        header = QHBoxLayout()

        title_area = QVBoxLayout()
        title_area.setSpacing(4)

        title = QLabel("Dashboard")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Monitor your reconnaissance activities and results."
        )
        subtitle.setObjectName("Subtitle")

        title_area.addWidget(title)
        title_area.addWidget(subtitle)

        header.addLayout(title_area)
        header.addStretch()

        self.system_status = QLabel("System Ready")
        self.system_status.setStyleSheet("""
            QLabel {
                background-color: #123D35;
                color: #34D399;
                border: 1px solid #246B59;
                border-radius: 10px;
                padding: 8px 14px;
                font-size: 13px;
                font-weight: 600;
            }
        """)

        header.addWidget(self.system_status)

        refresh_button = QPushButton("↻  Refresh")
        refresh_button.setCursor(
            Qt.CursorShape.PointingHandCursor
        )
        refresh_button.clicked.connect(self.refresh_dashboard)

        header.addWidget(refresh_button)

        layout.addLayout(header)

        # ---------------- STATISTICS CARDS ----------------

        stats_layout = QGridLayout()
        stats_layout.setSpacing(14)

        stats = [
            {
                "title": "Total Scans",
                "key": "total_scans",
                "icon": "◉",
                "color": "#60A5FA",
                "description": "All scan records",
            },
            {
                "title": "Discovered IPs",
                "key": "discovered_ips",
                "icon": "◎",
                "color": "#34D399",
                "description": "Unique IP addresses",
            },
            {
                "title": "Open Ports",
                "key": "open_ports",
                "icon": "⇄",
                "color": "#FBBF24",
                "description": "Detected open ports",
            },
            {
                "title": "DNS Records",
                "key": "dns_records",
                "icon": "⌘",
                "color": "#A78BFA",
                "description": "Successful DNS lookups",
            },
        ]

        for index, item in enumerate(stats):

            card = QFrame()
            card.setObjectName("StatCard")
            card.setMinimumHeight(135)

            card.setStyleSheet("""
                QFrame#StatCard {
                    background-color: #17263D;
                    border: 1px solid #2B405E;
                    border-radius: 14px;
                }
            """)

            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(18, 15, 18, 15)
            card_layout.setSpacing(7)

            top_row = QHBoxLayout()

            name_label = QLabel(item["title"])
            name_label.setStyleSheet("""
                color: #A9B9D0;
                font-size: 14px;
                font-weight: 600;
                border: none;
                background: transparent;
            """)

            icon_label = QLabel(item["icon"])
            icon_label.setStyleSheet(f"""
                color: {item["color"]};
                font-size: 23px;
                font-weight: bold;
                border: none;
                background: transparent;
            """)

            top_row.addWidget(name_label)
            top_row.addStretch()
            top_row.addWidget(icon_label)

            value_label = QLabel("0")
            value_label.setStyleSheet(f"""
                color: {item["color"]};
                font-size: 29px;
                font-weight: 700;
                border: none;
                background: transparent;
            """)

            description = QLabel(item["description"])
            description.setStyleSheet("""
                color: #7186A3;
                font-size: 12px;
                border: none;
                background: transparent;
            """)

            card_layout.addLayout(top_row)
            card_layout.addWidget(value_label)
            card_layout.addWidget(description)

            self.dashboard_values[item["key"]] = value_label

            stats_layout.addWidget(card, 0, index)

        layout.addLayout(stats_layout)

        # ---------------- ANALYTICS SECTION ----------------

        analytics_layout = QHBoxLayout()
        analytics_layout.setSpacing(15)

        # Engine Analytics Card

        engine_card = QFrame()
        engine_card.setObjectName("ContentCard")
        engine_card.setMinimumHeight(360)

        engine_layout = QVBoxLayout(engine_card)
        engine_layout.setContentsMargins(22, 20, 22, 20)
        engine_layout.setSpacing(8)

        engine_title = QLabel("Scan Engine Analytics")
        engine_title.setStyleSheet("""
            color: #F1F5F9;
            font-size: 20px;
            font-weight: 700;
            border: none;
            background: transparent;
        """)

        engine_subtitle = QLabel(
            "Distribution of reconnaissance activities"
        )
        engine_subtitle.setStyleSheet("""
            color: #A9B9D0;
            font-size: 14px;
            border: none;
            background: transparent;
        """)

        engine_layout.addWidget(engine_title)
        engine_layout.addWidget(engine_subtitle)

        engines = [
            ("Nmap", "#60A5FA"),
            ("DNS", "#A78BFA"),
            ("Subfinder", "#34D399"),
            ("HTTPX", "#FBBF24"),
            ("Other", "#94A3B8"),
        ]

        for engine_name, color in engines:

            row = QVBoxLayout()
            row.setSpacing(5)

            top = QHBoxLayout()
            top.setSpacing(10)

            # Engine name

            name_label = QLabel(engine_name)
            name_label.setMinimumHeight(25)

            name_label.setAlignment(
                Qt.AlignmentFlag.AlignVCenter
                | Qt.AlignmentFlag.AlignLeft
            )

            name_label.setStyleSheet("""
                QLabel {
                    color: #E5EDF8;
                    font-size: 13px;
                    font-weight: 700;
                    padding: 2px 0px;
                    border: none;
                    background: transparent;
                }
            """)

            # Scan count

            count_label = QLabel("0 scans")
            count_label.setMinimumHeight(25)

            count_label.setAlignment(
                Qt.AlignmentFlag.AlignVCenter
                | Qt.AlignmentFlag.AlignRight
            )

            count_label.setStyleSheet("""
                QLabel {
                    color: #C0CEE0;
                    font-size: 12px;
                    font-weight: 600;
                    padding: 2px 0px;
                    border: none;
                    background: transparent;
                }
            """)

            top.addWidget(name_label)
            top.addStretch()
            top.addWidget(count_label)

            # Progress bar

            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(0)
            bar.setTextVisible(False)
            bar.setFixedHeight(12)

            bar.setStyleSheet(f"""
                QProgressBar {{
                    background-color: #263B57;
                    border: none;
                    border-radius: 6px;
                }}

                QProgressBar::chunk {{
                    background-color: {color};
                    border-radius: 6px;
                }}
            """)

            row.addLayout(top)
            row.addWidget(bar)

            engine_layout.addLayout(row)

            self.engine_bars[engine_name] = bar
            self.engine_counts[engine_name] = count_label

        analytics_layout.addWidget(engine_card, 3)

        # ---------------- QUICK ACTIONS ----------------

        actions_card = QFrame()
        actions_card.setObjectName("ContentCard")
        actions_card.setMinimumWidth(220)
        actions_card.setMinimumHeight(360)

        actions_layout = QVBoxLayout(actions_card)
        actions_layout.setContentsMargins(22, 20, 22, 20)
        actions_layout.setSpacing(14)

        actions_title = QLabel("Quick Actions")
        actions_title.setStyleSheet("""
            color: #F1F5F9;
            font-size: 20px;
            font-weight: 700;
            border: none;
            background: transparent;
        """)

        actions_subtitle = QLabel(
            "Navigate to your workspace"
        )
        actions_subtitle.setStyleSheet("""
            color: #A9B9D0;
            font-size: 14px;
            border: none;
            background: transparent;
        """)

        actions_layout.addWidget(actions_title)
        actions_layout.addWidget(actions_subtitle)

        quick_actions = [
            ("＋  Manage Targets", 1),
            ("⌕  Start Recon", 3),
            ("▤  View Scan History", 4),
            ("⇩  Export Reports", 5),
        ]

        for label, page_index in quick_actions:

            button = QPushButton(label)
            button.setMinimumHeight(43)
            button.setCursor(
                Qt.CursorShape.PointingHandCursor
            )

            button.setStyleSheet("""
                QPushButton {
                    color: #E5EDF8;
                    font-size: 14px;
                    font-weight: 600;
                    padding: 8px 12px;
                    text-align: left;
                }
            """)

            button.clicked.connect(
                lambda checked=False, i=page_index: self.change_page(i)
            )

            actions_layout.addWidget(button)

        actions_layout.addStretch()

        analytics_layout.addWidget(actions_card, 2)

        layout.addLayout(analytics_layout)

        # ---------------- TARGETS OVERVIEW ----------------

        targets_header = QHBoxLayout()

        targets_title = QLabel("Targets Overview")
        targets_title.setStyleSheet("""
            color: #F1F5F9;
            font-size: 20px;
            font-weight: 700;
        """)

        targets_hint = QLabel("Latest activity per target")
        targets_hint.setStyleSheet("""
            color: #A9B9D0;
            font-size: 13px;
        """)

        targets_header.addWidget(targets_title)
        targets_header.addStretch()
        targets_header.addWidget(targets_hint)

        layout.addLayout(targets_header)

        self.targets_container = QWidget()
        self.targets_layout = QGridLayout(self.targets_container)
        self.targets_layout.setContentsMargins(0, 0, 0, 0)
        self.targets_layout.setSpacing(12)

        layout.addWidget(self.targets_container)

        # ---------------- RECENT SCANS ----------------

        recent_header = QHBoxLayout()

        recent_title = QLabel("Recent Scans")
        recent_title.setStyleSheet("""
            color: #F1F5F9;
            font-size: 20px;
            font-weight: 700;
        """)

        recent_hint = QLabel("Latest reconnaissance operations")
        recent_hint.setStyleSheet("""
            color: #A9B9D0;
            font-size: 13px;
        """)

        recent_header.addWidget(recent_title)
        recent_header.addStretch()
        recent_header.addWidget(recent_hint)

        layout.addLayout(recent_header)

        self.recent_container = QWidget()
        self.recent_layout = QGridLayout(self.recent_container)
        self.recent_layout.setContentsMargins(0, 0, 0, 0)
        self.recent_layout.setSpacing(12)

        layout.addWidget(self.recent_container)

        layout.addStretch()

        scroll.setWidget(content)
        page_layout.addWidget(scroll)

        self.refresh_dashboard()

        return page

    # --------------------------------------------------
    # READ SCAN FILES
    # --------------------------------------------------

    def read_scan_files(self):

        scans = []

        SCANS_DIR.mkdir(parents=True, exist_ok=True)

        for file_path in SCANS_DIR.glob("*.json"):

            try:

                with file_path.open(
                    "r",
                    encoding="utf-8"
                ) as file:

                    data = json.load(file)

                if not isinstance(data, dict):
                    continue

                data["_file_name"] = file_path.name
                data["_file_path"] = str(file_path)

                scans.append(data)

            except (OSError, json.JSONDecodeError):
                continue

        return scans

    # --------------------------------------------------
    # ENGINE DETECTION
    # --------------------------------------------------

    @staticmethod
    def get_engine(scan):

        file_name = str(
            scan.get("_file_name", "")
        ).lower()

        mode = str(
            scan.get("mode", "")
        ).lower()

        combined = f"{file_name} {mode}"

        if "httpx" in combined:
            return "HTTPX"

        if "subfinder" in combined:
            return "Subfinder"

        if "nmap" in combined:
            return "Nmap"

        if "dns" in combined:
            return "DNS"

        if "records" in scan and "domain" in scan:
            return "DNS"

        if "subdomains" in scan:
            return "Subfinder"

        if "hosts" in scan or "discovery_success" in scan:
            return "Nmap"

        if (
            "results" in scan
            and (
                "probed_count" in scan
                or "authorized_targets" in scan
            )
        ):
            return "HTTPX"

        return "Other"

    # --------------------------------------------------
    # TARGET NAME
    # --------------------------------------------------

    @staticmethod
    def get_target(scan):

        possible_targets = [
            "domain",
            "target",
            "url",
            "host",
            "hostname",
            "input",
        ]

        for key in possible_targets:

            value = scan.get(key)

            if isinstance(value, str) and value.strip():
                return value.strip()

        subdomains = scan.get("subdomains")

        if isinstance(subdomains, list) and subdomains:
            return str(subdomains[0])

        return "Unknown Target"

    # --------------------------------------------------
    # TIMESTAMP
    # --------------------------------------------------

    @staticmethod
    def format_timestamp(timestamp):

        if not timestamp:
            return "Unknown"

        try:

            parsed = datetime.fromisoformat(
                str(timestamp).replace("Z", "+00:00")
            )

            return parsed.astimezone().strftime(
                "%Y-%m-%d %H:%M"
            )

        except (
            ValueError,
            TypeError,
            AttributeError,
        ):
            return "Unknown"

    # --------------------------------------------------
    # SORT SCANS
    # --------------------------------------------------

    @staticmethod
    def sort_scans(scans):

        return sorted(
            scans,
            key=lambda scan: str(
                scan.get("timestamp", "")
            ),
            reverse=True
        )

    # --------------------------------------------------
    # DISCOVERED IPS
    # --------------------------------------------------

    @staticmethod
    def collect_discovered_ips(scans):

        discovered_ips = set()

        for scan in scans:

            for host in scan.get("hosts", []):

                if not isinstance(host, dict):
                    continue

                ip = host.get("ip")

                if ip:
                    discovered_ips.add(str(ip))

            addresses = scan.get("addresses", {})

            if isinstance(addresses, dict):

                for record_type in ("A", "AAAA"):

                    values = addresses.get(record_type, [])

                    if isinstance(values, list):

                        for ip in values:
                            discovered_ips.add(str(ip))

            for result in scan.get("results", []):

                if not isinstance(result, dict):
                    continue

                ip = result.get("ip")

                if ip:
                    discovered_ips.add(str(ip))

        return discovered_ips

    # --------------------------------------------------
    # OPEN PORTS
    # --------------------------------------------------

    @staticmethod
    def count_open_ports(scans):

        open_ports = set()

        for scan in scans:

            for host in scan.get("hosts", []):

                if not isinstance(host, dict):
                    continue

                host_ip = host.get("ip", "unknown")

                for port in host.get("ports", []):

                    if not isinstance(port, dict):
                        continue

                    state = str(
                        port.get("state", "")
                    ).lower()

                    if state == "open":

                        port_number = port.get(
                            "port",
                            port.get("portid", "unknown")
                        )

                        protocol = port.get(
                            "protocol",
                            "unknown"
                        )

                        open_ports.add(
                            (host_ip, port_number, protocol)
                        )

        return len(open_ports)

    # --------------------------------------------------
    # DNS RECORDS
    # --------------------------------------------------

    @staticmethod
    def count_dns_records(scans):

        total = 0

        for scan in scans:

            records = scan.get("records", {})

            if not isinstance(records, dict):
                continue

            for record_data in records.values():

                if not isinstance(record_data, dict):
                    continue

                if (
                    record_data.get("success") is True
                    and record_data.get("output")
                ):
                    total += 1

        return total

    # --------------------------------------------------
    # SCAN STATUS
    # --------------------------------------------------

    @staticmethod
    def get_scan_status(scan, engine):

        if scan.get("error"):
            return "Failed"

        if engine == "DNS":

            records = scan.get("records", {})

            if isinstance(records, dict):

                successful = any(
                    isinstance(item, dict)
                    and item.get("success") is True
                    for item in records.values()
                )

                return (
                    "Completed"
                    if successful
                    else "Check Result"
                )

        if engine == "Nmap":

            if (
                scan.get("discovery_success") is True
                or scan.get("success") is True
            ):
                return "Completed"

            return "Check Result"

        if engine in ("Subfinder", "HTTPX"):
            return "Completed"

        return str(scan.get("status", "Completed"))

    # --------------------------------------------------
    # SCAN TYPE
    # --------------------------------------------------

    @staticmethod
    def get_scan_type(scan, engine):

        mode = scan.get("mode")

        if mode:
            return str(mode).replace(
                "_", " "
            ).title()

        defaults = {
            "Nmap": "Nmap Scan",
            "DNS": "DNS Discovery",
            "Subfinder": "Subdomain Discovery",
            "HTTPX": "HTTP Probing",
            "Other": "Recon Scan",
        }

        return defaults.get(engine, "Recon Scan")

    # --------------------------------------------------
    # EMPTY STATE
    # --------------------------------------------------

    @staticmethod
    def create_empty_label(message):

        label = QLabel(message)
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        label.setStyleSheet("""
            color: #A9B9D0;
            font-size: 13px;
            padding: 24px;
            background-color: #17263D;
            border: 1px dashed #344B69;
            border-radius: 10px;
        """)

        return label

    # --------------------------------------------------
    # CLEAR LAYOUT
    # --------------------------------------------------

    @staticmethod
    def clear_layout(layout):

        while layout.count():

            item = layout.takeAt(0)

            widget = item.widget()

            if widget:
                widget.deleteLater()

            elif item.layout():
                MainWindow.clear_layout(item.layout())

    # --------------------------------------------------
    # TARGET CARDS
    # --------------------------------------------------

    def update_targets_overview(self, scans):

        self.clear_layout(self.targets_layout)

        target_map = {}

        for scan in self.sort_scans(scans):

            target = self.get_target(scan)

            if target == "Unknown Target":
                continue

            if target not in target_map:
                target_map[target] = scan

        targets = list(target_map.items())[:6]

        if not targets:

            self.targets_layout.addWidget(
                self.create_empty_label(
                    "No target activity yet. Run your first scan to see targets here."
                ),
                0, 0, 1, 2
            )

            return

        for index, (target, scan) in enumerate(targets):

            engine = self.get_engine(scan)
            status = self.get_scan_status(scan, engine)
            scan_type = self.get_scan_type(scan, engine)

            date = self.format_timestamp(
                scan.get("timestamp")
            )

            card = QFrame()
            card.setObjectName("ContentCard")
            card.setMinimumHeight(135)

            card.setStyleSheet("""
                QFrame#ContentCard {
                    background-color: #17263D;
                    border: 1px solid #2B405E;
                    border-radius: 12px;
                }
            """)

            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(17, 15, 17, 15)
            card_layout.setSpacing(10)

            top = QHBoxLayout()

            target_label = QLabel(target)
            target_label.setStyleSheet("""
                color: #E5EDF8;
                font-size: 15px;
                font-weight: 700;
                border: none;
                background: transparent;
            """)

            status_color = (
                "#34D399"
                if status == "Completed"
                else "#FBBF24"
                if status == "Check Result"
                else "#F87171"
            )

            status_label = QLabel(status)
            status_label.setStyleSheet(f"""
                color: {status_color};
                background-color: #10283A;
                border: 1px solid {status_color};
                border-radius: 8px;
                padding: 5px 9px;
                font-size: 11px;
                font-weight: 600;
            """)

            top.addWidget(target_label, 1)
            top.addWidget(status_label)

            engine_label = QLabel(
                f"{engine}  •  {scan_type}"
            )
            engine_label.setStyleSheet("""
                color: #A9B9D0;
                font-size: 13px;
                border: none;
                background: transparent;
            """)

            date_label = QLabel(
                f"Last activity: {date}"
            )
            date_label.setStyleSheet("""
                color: #8194AE;
                font-size: 12px;
                border: none;
                background: transparent;
            """)

            card_layout.addLayout(top)
            card_layout.addWidget(engine_label)
            card_layout.addWidget(date_label)

            self.targets_layout.addWidget(
                card,
                index // 2,
                index % 2
            )

    # --------------------------------------------------
    # RECENT SCAN CARDS
    # --------------------------------------------------

    def update_recent_scans(self, scans):

        self.clear_layout(self.recent_layout)

        recent_scans = self.sort_scans(scans)[:6]

        if not recent_scans:

            self.recent_layout.addWidget(
                self.create_empty_label(
                    "No scan records available yet."
                ),
                0, 0, 1, 2
            )

            return

        engine_colors = {
            "Nmap": "#60A5FA",
            "DNS": "#A78BFA",
            "Subfinder": "#34D399",
            "HTTPX": "#FBBF24",
            "Other": "#94A3B8",
        }

        for index, scan in enumerate(recent_scans):

            engine = self.get_engine(scan)
            target = self.get_target(scan)
            scan_type = self.get_scan_type(scan, engine)
            status = self.get_scan_status(scan, engine)

            date = self.format_timestamp(
                scan.get("timestamp")
            )

            color = engine_colors.get(
                engine,
                "#94A3B8"
            )

            card = QFrame()
            card.setObjectName("ContentCard")
            card.setMinimumHeight(120)

            card.setStyleSheet("""
                QFrame#ContentCard {
                    background-color: #17263D;
                    border: 1px solid #2B405E;
                    border-radius: 12px;
                }
            """)

            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(16, 14, 16, 14)
            card_layout.setSpacing(8)

            top = QHBoxLayout()

            engine_label = QLabel(engine)
            engine_label.setStyleSheet(f"""
                color: {color};
                font-size: 13px;
                font-weight: 700;
                border: none;
                background: transparent;
            """)

            status_color = (
                "#34D399"
                if status == "Completed"
                else "#FBBF24"
                if status == "Check Result"
                else "#F87171"
            )

            status_label = QLabel(status)
            status_label.setStyleSheet(f"""
                color: {status_color};
                font-size: 12px;
                font-weight: 600;
                border: none;
                background: transparent;
            """)

            top.addWidget(engine_label)
            top.addStretch()
            top.addWidget(status_label)

            target_label = QLabel(target)
            target_label.setStyleSheet("""
                color: #E5EDF8;
                font-size: 15px;
                font-weight: 600;
                border: none;
                background: transparent;
            """)

            details = QLabel(
                f"{scan_type}  •  {date}"
            )
            details.setStyleSheet("""
                color: #A9B9D0;
                font-size: 12px;
                border: none;
                background: transparent;
            """)

            card_layout.addLayout(top)
            card_layout.addWidget(target_label)
            card_layout.addWidget(details)

            self.recent_layout.addWidget(
                card,
                index // 2,
                index % 2
            )

    # --------------------------------------------------
    # ENGINE ANALYTICS
    # --------------------------------------------------

    def update_engine_analytics(self, scans):

        engines = {
            "Nmap": 0,
            "DNS": 0,
            "Subfinder": 0,
            "HTTPX": 0,
            "Other": 0,
        }

        for scan in scans:

            engine = self.get_engine(scan)

            if engine not in engines:
                engine = "Other"

            engines[engine] += 1

        total = len(scans)

        for engine, count in engines.items():

            percentage = (
                round((count / total) * 100)
                if total > 0
                else 0
            )

            self.engine_bars[engine].setValue(
                percentage
            )

            self.engine_counts[engine].setText(
                f"{count} scans"
            )

    # --------------------------------------------------
    # DASHBOARD REFRESH
    # --------------------------------------------------

    def refresh_dashboard(self):

        scans = self.read_scan_files()

        total_scans = len(scans)

        discovered_ips = self.collect_discovered_ips(
            scans
        )

        open_ports = self.count_open_ports(scans)

        dns_records = self.count_dns_records(scans)

        self.dashboard_values["total_scans"].setText(
            str(total_scans)
        )

        self.dashboard_values["discovered_ips"].setText(
            str(len(discovered_ips))
        )

        self.dashboard_values["open_ports"].setText(
            str(open_ports)
        )

        self.dashboard_values["dns_records"].setText(
            str(dns_records)
        )

        self.update_engine_analytics(scans)
        self.update_targets_overview(scans)
        self.update_recent_scans(scans)

        if total_scans == 0:

            self.system_status.setText("No Scan Data")

            self.system_status.setStyleSheet("""
                QLabel {
                    background-color: #332A18;
                    color: #FBBF24;
                    border: 1px solid #80601D;
                    border-radius: 10px;
                    padding: 8px 14px;
                    font-size: 13px;
                    font-weight: 600;
                }
            """)

        else:

            self.system_status.setText("System Ready")

            self.system_status.setStyleSheet("""
                QLabel {
                    background-color: #123D35;
                    color: #34D399;
                    border: 1px solid #246B59;
                    border-radius: 10px;
                    padding: 8px 14px;
                    font-size: 13px;
                    font-weight: 600;
                }
            """)

    # --------------------------------------------------
    # NAVIGATION
    # --------------------------------------------------

    def change_page(self, index):

        if index < 0 or index >= self.pages.count():
            return

        self.pages.setCurrentIndex(index)

        for i, button in enumerate(self.nav_buttons):
            button.setChecked(i == index)

        if index == 0:
            self.refresh_dashboard()

        elif index == 2 and self.scope_manager_page:
            self.scope_manager_page.load_scopes()

        elif index == 4 and self.scan_history_page:
            self.scan_history_page.load_history()

        elif index == 5 and self.export_reports_page:
            self.export_reports_page.load_scans()
