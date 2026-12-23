
import json
from pathlib import Path

from PySide6.QtCore import QThread, Signal, Qt
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QLabel,
    QComboBox,
    QLineEdit,
    QPushButton,
    QGroupBox,
    QTextEdit,
    QProgressBar,
    QMessageBox,
    QSplitter,
    QScrollArea,
    QSizePolicy,
    QButtonGroup,
)

from core.managers.scope_manager import SCOPES_DIR, load_scope

from core.nmap_scanner import (
    discover_hosts,
    scan_ports,
    save_scan_result,
)

from core.recon.dns_discovery import (
    authorized_dns_discovery,
    save_dns_result,
)

from core.recon.subfinder_scanner import (
    discover_subdomains,
    save_subfinder_result,
)

from core.recon.httpx_scanner import (
    discover_http_services,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCANS_DIR = PROJECT_ROOT / "data" / "scans"


# ==================================================
# NMAP WORKER
# ==================================================

class NmapWorker(QThread):

    scan_completed = Signal(dict, str)
    scan_failed = Signal(str)

    def __init__(self, target, program_name, scan_mode, ports=None):
        super().__init__()

        self.target = target
        self.program_name = program_name
        self.scan_mode = scan_mode
        self.ports = ports

    def run(self):
        try:

            if self.scan_mode == "host_discovery":

                result = discover_hosts(
                    target=self.target,
                    program_name=self.program_name
                )

            elif self.scan_mode == "port_scan":

                result = scan_ports(
                    target=self.target,
                    program_name=self.program_name,
                    ports=self.ports
                )

            else:
                raise RuntimeError(
                    "Unsupported Nmap scan mode."
                )

            output_path = save_scan_result(result)

            self.scan_completed.emit(
                result,
                str(output_path)
            )

        except Exception as error:
            self.scan_failed.emit(str(error))


# ==================================================
# DNS WORKER
# ==================================================

class DNSWorker(QThread):

    scan_completed = Signal(dict, str)
    scan_failed = Signal(str)

    def __init__(self, domain, program_name):
        super().__init__()

        self.domain = domain
        self.program_name = program_name

    def run(self):
        try:

            result = authorized_dns_discovery(
                domain=self.domain,
                program_name=self.program_name
            )

            output_path = save_dns_result(result)

            self.scan_completed.emit(
                result,
                str(output_path)
            )

        except Exception as error:
            self.scan_failed.emit(str(error))


# ==================================================
# SUBFINDER WORKER
# ==================================================

class SubfinderWorker(QThread):

    scan_completed = Signal(dict, str)
    scan_failed = Signal(str)

    def __init__(self, domain, program_name):
        super().__init__()

        self.domain = domain
        self.program_name = program_name

    def run(self):
        try:

            result = discover_subdomains(
                domain=self.domain,
                program_name=self.program_name
            )

            output_path = save_subfinder_result(result)

            self.scan_completed.emit(
                result,
                str(output_path)
            )

        except Exception as error:
            self.scan_failed.emit(str(error))


# ==================================================
# HTTPX WORKER
# ==================================================

class HTTPXWorker(QThread):

    scan_completed = Signal(dict, str)
    scan_failed = Signal(str)

    def __init__(self, program_name, subfinder_file):
        super().__init__()

        self.program_name = program_name
        self.subfinder_file = subfinder_file

    def run(self):
        try:

            result = discover_http_services(
                program_name=self.program_name,
                subfinder_file=self.subfinder_file
            )

            # discover_http_services already saves its result.
            # Find the exact output file using its timestamp.

            timestamp = result.get("timestamp", "")

            matching_file = None

            if timestamp:

                matching_files = sorted(
                    SCANS_DIR.glob("httpx_*.json"),
                    key=lambda path: path.stat().st_mtime,
                    reverse=True
                )

                for file_path in matching_files:

                    try:

                        with file_path.open(
                            "r",
                            encoding="utf-8"
                        ) as file:

                            saved_data = json.load(file)

                        if saved_data.get("timestamp") == timestamp:
                            matching_file = file_path
                            break

                    except (OSError, json.JSONDecodeError):
                        continue

            if matching_file is None:

                raise RuntimeError(
                    "HTTPX completed, but its saved result file "
                    "could not be located."
                )

            self.scan_completed.emit(
                result,
                str(matching_file)
            )

        except Exception as error:
            self.scan_failed.emit(str(error))


# ==================================================
# RECON MODULES PAGE
# ==================================================

class ReconModulesPage(QWidget):

    def __init__(self):
        super().__init__()

        self.worker = None
        self.current_scope = None
        self.active_engine = None

        self.init_ui()
        self.load_programs()
        self.refresh_subfinder_files()

    # --------------------------------------------------
    # UI
    # --------------------------------------------------

    def init_ui(self):

        main_layout = QVBoxLayout(self)

        main_layout.setContentsMargins(
            25, 18, 25, 18
        )

        main_layout.setSpacing(10)

        # --------------------------------------------------
        # HEADER
        # --------------------------------------------------

        title = QLabel("Recon Modules")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Run authorized reconnaissance operations using ReconX engines."
        )

        subtitle.setObjectName("PageSubtitle")

        main_layout.addWidget(title)
        main_layout.addWidget(subtitle)

        # --------------------------------------------------
        # MAIN SPLITTER
        # --------------------------------------------------

        self.main_splitter = QSplitter(
            Qt.Orientation.Horizontal
        )

        self.main_splitter.setChildrenCollapsible(False)
        self.main_splitter.setHandleWidth(7)

        # --------------------------------------------------
        # LEFT PANEL
        # --------------------------------------------------

        left_panel = QWidget()

        left_layout = QVBoxLayout(left_panel)

        left_layout.setContentsMargins(
            0, 0, 0, 0
        )

        left_layout.setSpacing(10)

        # --------------------------------------------------
        # SCOPE CONFIGURATION
        # --------------------------------------------------

        scope_group = QGroupBox(
            "Scope Configuration"
        )

        scope_layout = QVBoxLayout(scope_group)

        scope_layout.setContentsMargins(
            12, 14, 12, 12
        )

        scope_layout.setSpacing(7)

        scope_layout.addWidget(
            QLabel("Select Program")
        )

        self.program_combo = QComboBox()

        self.program_combo.currentIndexChanged.connect(
            self.on_program_changed
        )

        scope_layout.addWidget(
            self.program_combo
        )

        self.scope_info = QLabel(
            "No scope selected."
        )

        self.scope_info.setWordWrap(True)
        self.scope_info.setObjectName("ScopeInfo")

        scope_layout.addWidget(
            self.scope_info
        )

        left_layout.addWidget(
            scope_group
        )

        # --------------------------------------------------
        # ENGINE SELECTION - BUTTONS
        # --------------------------------------------------

        engine_group = QGroupBox(
            "Recon Engine"
        )

        engine_layout = QVBoxLayout(
            engine_group
        )

        engine_layout.setContentsMargins(
            12, 14, 12, 12
        )

        engine_layout.setSpacing(12)

        engine_layout.addWidget(
            QLabel("Select Engine")
        )

        self.engine_button_group = QButtonGroup(self)
        self.engine_button_group.setExclusive(True)

        self.engine_buttons = {}

        engine_options = [
            ("Nmap Scanner", "nmap"),
            ("DNS Discovery", "dns"),
            ("Subfinder", "subfinder"),
            ("HTTPX", "httpx"),
        ]

        engine_buttons_layout = QGridLayout()

        engine_buttons_layout.setSpacing(8)

        for index, (label, engine_id) in enumerate(
            engine_options
        ):

            button = QPushButton(label)

            button.setCheckable(True)
            button.setMinimumHeight(46)

            button.setCursor(
                Qt.CursorShape.PointingHandCursor
            )

            button.setStyleSheet("""
                QPushButton {
                    background-color: #0F1B30;
                    color: #CBD5E1;
                    border: 1px solid #365071;
                    border-radius: 8px;
                    padding: 8px 5px;
                    font-size: 12px;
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

                QPushButton:disabled {
                    background-color: #334155;
                    color: #94A3B8;
                }
            """)

            self.engine_button_group.addButton(
                button
            )

            self.engine_buttons[engine_id] = button

            engine_buttons_layout.addWidget(
                button,
                0,
                index
            )

            button.clicked.connect(
                lambda checked=False, selected_engine=engine_id:
                self.on_engine_changed(selected_engine)
            )

        self.engine_buttons["nmap"].setChecked(True)

        engine_layout.addLayout(
            engine_buttons_layout
        )

        left_layout.addWidget(
            engine_group
        )

        # --------------------------------------------------
        # NMAP CONFIGURATION
        # --------------------------------------------------

        self.nmap_group = QGroupBox(
            "Nmap Configuration"
        )

        nmap_layout = QGridLayout(
            self.nmap_group
        )

        nmap_layout.setContentsMargins(
            12, 14, 12, 12
        )

        nmap_layout.setHorizontalSpacing(10)
        nmap_layout.setVerticalSpacing(9)

        nmap_layout.addWidget(
            QLabel("Scan Type"),
            0,
            0
        )

        self.scan_mode_combo = QComboBox()

        self.scan_mode_combo.addItem(
            "Host Discovery",
            "host_discovery"
        )

        self.scan_mode_combo.addItem(
            "TCP Port Scan",
            "port_scan"
        )

        self.scan_mode_combo.currentIndexChanged.connect(
            self.on_scan_mode_changed
        )

        nmap_layout.addWidget(
            self.scan_mode_combo,
            0,
            1
        )

        self.nmap_target_label = QLabel(
            "Target IP"
        )

        nmap_layout.addWidget(
            self.nmap_target_label,
            1,
            0
        )

        self.target_input = QLineEdit()

        self.target_input.setPlaceholderText(
            "Authorized IPv4 address"
        )

        nmap_layout.addWidget(
            self.target_input,
            1,
            1
        )

        self.ports_label = QLabel(
            "Ports"
        )

        nmap_layout.addWidget(
            self.ports_label,
            2,
            0
        )

        self.ports_input = QLineEdit()

        self.ports_input.setPlaceholderText(
            "Example: 80,443"
        )

        nmap_layout.addWidget(
            self.ports_input,
            2,
            1
        )

        nmap_layout.setColumnStretch(
            1,
            1
        )

        left_layout.addWidget(
            self.nmap_group
        )

        # --------------------------------------------------
        # DNS CONFIGURATION
        # --------------------------------------------------

        self.dns_group = QGroupBox(
            "DNS Discovery Configuration"
        )

        dns_layout = QVBoxLayout(
            self.dns_group
        )

        dns_layout.setContentsMargins(
            12, 14, 12, 12
        )

        dns_layout.setSpacing(7)

        dns_layout.addWidget(
            QLabel("Target Domain")
        )

        self.domain_input = QLineEdit()

        self.domain_input.setPlaceholderText(
            "Example: example.com"
        )

        dns_layout.addWidget(
            self.domain_input
        )

        dns_note = QLabel(
            "DNS records only. Discovered IPs are not automatically "
            "authorized for scanning."
        )

        dns_note.setWordWrap(True)
        dns_note.setObjectName("Subtitle")

        dns_layout.addWidget(
            dns_note
        )

        left_layout.addWidget(
            self.dns_group
        )

        # --------------------------------------------------
        # SUBFINDER CONFIGURATION
        # --------------------------------------------------

        self.subfinder_group = QGroupBox(
            "Subfinder Configuration"
        )

        subfinder_layout = QVBoxLayout(
            self.subfinder_group
        )

        subfinder_layout.setContentsMargins(
            12, 14, 12, 12
        )

        subfinder_layout.setSpacing(7)

        subfinder_layout.addWidget(
            QLabel("Root Domain")
        )

        self.subfinder_domain_input = QLineEdit()

        self.subfinder_domain_input.setPlaceholderText(
            "Example: example.com"
        )

        subfinder_layout.addWidget(
            self.subfinder_domain_input
        )

        subfinder_note = QLabel(
            "Passive subdomain enumeration. Discovered hosts are "
            "filtered through the selected scope."
        )

        subfinder_note.setWordWrap(True)
        subfinder_note.setObjectName("Subtitle")

        subfinder_layout.addWidget(
            subfinder_note
        )

        left_layout.addWidget(
            self.subfinder_group
        )

        # --------------------------------------------------
        # HTTPX CONFIGURATION
        # --------------------------------------------------

        self.httpx_group = QGroupBox(
            "HTTPX Configuration"
        )

        httpx_layout = QVBoxLayout(
            self.httpx_group
        )

        httpx_layout.setContentsMargins(
            12, 14, 12, 12
        )

        httpx_layout.setSpacing(7)

        httpx_layout.addWidget(
            QLabel("Select Subfinder Result")
        )

        file_row = QHBoxLayout()

        self.subfinder_file_combo = QComboBox()

        self.subfinder_file_combo.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed
        )

        file_row.addWidget(
            self.subfinder_file_combo,
            1
        )

        self.refresh_files_button = QPushButton(
            "↻"
        )

        self.refresh_files_button.setToolTip(
            "Refresh Subfinder result files"
        )

        self.refresh_files_button.setFixedWidth(42)

        self.refresh_files_button.clicked.connect(
            self.refresh_subfinder_files
        )

        file_row.addWidget(
            self.refresh_files_button
        )

        httpx_layout.addLayout(
            file_row
        )

        httpx_note = QLabel(
            "HTTPX uses the selected Subfinder file and checks "
            "HTTP probing permission for every target before requests."
        )

        httpx_note.setWordWrap(True)
        httpx_note.setObjectName("Subtitle")

        httpx_layout.addWidget(
            httpx_note
        )

        settings_note = QLabel(
            "Threads: 5    |    Rate limit: 5 requests/sec    |    "
            "Timeout: 10 sec    |    Redirect following: Disabled"
        )

        settings_note.setWordWrap(True)
        settings_note.setObjectName("Subtitle")

        httpx_layout.addWidget(
            settings_note
        )

        left_layout.addWidget(
            self.httpx_group
        )

        # --------------------------------------------------
        # PERMISSIONS
        # --------------------------------------------------

        permission_group = QGroupBox(
            "Selected Scope Permissions"
        )

        permission_layout = QGridLayout(
            permission_group
        )

        permission_layout.setContentsMargins(
            12, 14, 12, 12
        )

        permission_layout.setHorizontalSpacing(14)
        permission_layout.setVerticalSpacing(9)

        self.active_permission = QLabel(
            "Active Scanning: Unknown"
        )

        self.host_permission = QLabel(
            "Host Discovery: Unknown"
        )

        self.http_permission = QLabel(
            "HTTP/HTTPS Probing: Unknown"
        )

        self.ports_permission = QLabel(
            "Allowed Ports: Unknown"
        )

        self.ports_permission.setWordWrap(True)

        permission_layout.addWidget(
            self.active_permission,
            0,
            0
        )

        permission_layout.addWidget(
            self.host_permission,
            0,
            1
        )

        permission_layout.addWidget(
            self.http_permission,
            1,
            0
        )

        permission_layout.addWidget(
            self.ports_permission,
            1,
            1
        )

        permission_layout.setColumnStretch(0, 1)
        permission_layout.setColumnStretch(1, 1)

        left_layout.addWidget(
            permission_group
        )

        # --------------------------------------------------
        # START BUTTON
        # --------------------------------------------------

        self.start_button = QPushButton(
            "▶  Start Nmap Scan"
        )

        self.start_button.setObjectName(
            "StartScanButton"
        )

        self.start_button.setMinimumHeight(44)

        self.start_button.setCursor(
            Qt.CursorShape.PointingHandCursor
        )

        self.start_button.setStyleSheet("""
            QPushButton#StartScanButton {
                background-color: #16A34A;
                color: #FFFFFF;
                border: 1px solid #15803D;
                border-radius: 8px;
                font-size: 14px;
                font-weight: bold;
                padding: 9px;
            }

            QPushButton#StartScanButton:hover {
                background-color: #15803D;
            }

            QPushButton#StartScanButton:pressed {
                background-color: #166534;
            }

            QPushButton#StartScanButton:disabled {
                background-color: #334155;
                color: #94A3B8;
                border: 1px solid #475569;
            }
        """)

        self.start_button.clicked.connect(
            self.start_scan
        )

        left_layout.addWidget(
            self.start_button
        )

        left_layout.addStretch()

        # --------------------------------------------------
        # LEFT SCROLL AREA
        # --------------------------------------------------

        left_scroll = QScrollArea()

        left_scroll.setWidgetResizable(True)

        left_scroll.setFrameShape(
            QScrollArea.Shape.NoFrame
        )

        left_scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )

        left_scroll.setWidget(
            left_panel
        )

        # --------------------------------------------------
        # RIGHT PANEL
        # --------------------------------------------------

        right_panel = QWidget()

        right_layout = QVBoxLayout(
            right_panel
        )

        right_layout.setContentsMargins(
            0, 0, 0, 0
        )

        right_layout.setSpacing(9)

        # --------------------------------------------------
        # STATUS
        # --------------------------------------------------

        status_group = QGroupBox(
            "Scan Status"
        )

        status_layout = QVBoxLayout(
            status_group
        )

        status_layout.setContentsMargins(
            14, 12, 14, 12
        )

        status_layout.setSpacing(7)

        self.status_label = QLabel(
            "Ready"
        )

        self.status_label.setObjectName(
            "StatusLabel"
        )

        self.progress_bar = QProgressBar()

        self.progress_bar.setRange(0, 0)
        self.progress_bar.setFixedHeight(7)
        self.progress_bar.hide()

        status_layout.addWidget(
            self.status_label
        )

        status_layout.addWidget(
            self.progress_bar
        )

        right_layout.addWidget(
            status_group
        )

        # --------------------------------------------------
        # OUTPUT SPLITTER
        # --------------------------------------------------

        self.output_splitter = QSplitter(
            Qt.Orientation.Vertical
        )

        self.output_splitter.setChildrenCollapsible(
            False
        )

        self.output_splitter.setHandleWidth(7)

        # --------------------------------------------------
        # EXECUTION LOGS
        # --------------------------------------------------

        logs_group = QGroupBox(
            "Execution Logs"
        )

        logs_layout = QVBoxLayout(
            logs_group
        )

        logs_layout.setContentsMargins(
            12, 14, 12, 12
        )

        self.logs_output = QTextEdit()

        self.logs_output.setReadOnly(True)
        self.logs_output.setMinimumHeight(120)

        self.logs_output.setPlaceholderText(
            "Execution logs will appear here..."
        )

        logs_layout.addWidget(
            self.logs_output
        )

        # --------------------------------------------------
        # SCAN RESULTS
        # --------------------------------------------------

        results_group = QGroupBox(
            "Scan Results"
        )

        results_layout = QVBoxLayout(
            results_group
        )

        results_layout.setContentsMargins(
            12, 14, 12, 12
        )

        self.results_output = QTextEdit()

        self.results_output.setReadOnly(True)
        self.results_output.setMinimumHeight(150)

        self.results_output.setPlaceholderText(
            "Scan results will appear here..."
        )

        results_layout.addWidget(
            self.results_output
        )

        self.output_splitter.addWidget(
            logs_group
        )

        self.output_splitter.addWidget(
            results_group
        )

        self.output_splitter.setStretchFactor(0, 1)
        self.output_splitter.setStretchFactor(1, 1)

        right_layout.addWidget(
            self.output_splitter,
            1
        )

        # --------------------------------------------------
        # ADD PANELS
        # --------------------------------------------------

        self.main_splitter.addWidget(
            left_scroll
        )

        self.main_splitter.addWidget(
            right_panel
        )

        self.main_splitter.setStretchFactor(0, 4)
        self.main_splitter.setStretchFactor(1, 6)

        self.main_splitter.setSizes(
            [530, 800]
        )

        main_layout.addWidget(
            self.main_splitter,
            1
        )

        # Initial UI state

        self.on_engine_changed()
        self.on_scan_mode_changed()

    # --------------------------------------------------
    # LOGS
    # --------------------------------------------------

    def add_log(self, message):

        self.logs_output.append(message)

    # --------------------------------------------------
    # LOAD PROGRAMS
    # --------------------------------------------------

    def load_programs(self):

        self.program_combo.clear()

        SCOPES_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        scope_files = sorted(
            SCOPES_DIR.glob("*.json"),
            key=lambda path: path.stat().st_mtime,
            reverse=True
        )

        for scope_file in scope_files:

            try:

                with scope_file.open(
                    "r",
                    encoding="utf-8"
                ) as file:

                    scope_data = json.load(file)

                program_name = scope_data.get(
                    "program_name"
                )

                if program_name:

                    self.program_combo.addItem(
                        program_name,
                        program_name
                    )

            except (OSError, json.JSONDecodeError):
                continue

        if self.program_combo.count() == 0:

            self.scope_info.setText(
                "No valid scope configurations were found."
            )

            self.add_log(
                "[INFO] No saved scope configurations found."
            )

        else:

            self.on_program_changed()

    # --------------------------------------------------
    # SUBFINDER FILES
    # --------------------------------------------------

    def refresh_subfinder_files(self):

        self.subfinder_file_combo.clear()

        SCANS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        files = sorted(
            SCANS_DIR.glob("subfinder_*.json"),
            key=lambda path: path.stat().st_mtime,
            reverse=True
        )

        for file_path in files:

            self.subfinder_file_combo.addItem(
                file_path.name,
                str(file_path)
            )

        if not files:

            self.subfinder_file_combo.addItem(
                "No Subfinder results found",
                ""
            )

    # --------------------------------------------------
    # SCOPE SELECTION
    # --------------------------------------------------

    def on_program_changed(self, index=None):

        program_name = self.program_combo.currentData()

        if not program_name:

            self.current_scope = None

            self.scope_info.setText(
                "No scope selected."
            )

            return

        try:

            self.current_scope = load_scope(
                program_name
            )

            permissions = self.current_scope.get(
                "permissions",
                {}
            )

            allowed_targets = self.current_scope.get(
                "allowed_targets",
                []
            )

            wildcard_targets = self.current_scope.get(
                "wildcard_targets",
                []
            )

            excluded_targets = self.current_scope.get(
                "excluded_targets",
                []
            )

            self.scope_info.setText(
                f"Program: {program_name}\n"
                f"Allowed Targets: {len(allowed_targets)}   |   "
                f"Wildcards: {len(wildcard_targets)}   |   "
                f"Excluded: {len(excluded_targets)}"
            )

            self.active_permission.setText(
                "Active Scanning: "
                + self.permission_text(
                    permissions.get("active_scanning")
                )
            )

            self.host_permission.setText(
                "Host Discovery: "
                + self.permission_text(
                    permissions.get("host_discovery")
                )
            )

            self.http_permission.setText(
                "HTTP/HTTPS: "
                + self.permission_text(
                    permissions.get("http_probing")
                )
            )

            allowed_ports = permissions.get(
                "allowed_ports",
                []
            )

            self.ports_permission.setText(
                "Allowed Ports: "
                + (
                    ", ".join(map(str, allowed_ports))
                    if allowed_ports
                    else "None"
                )
            )

            self.add_log(
                f"[INFO] Scope loaded: {program_name}"
            )

        except Exception as error:

            self.current_scope = None

            self.scope_info.setText(
                f"Could not load scope: {error}"
            )

    @staticmethod
    def permission_text(value):

        return (
            "Enabled"
            if value is True
            else "Disabled"
        )

    # --------------------------------------------------
    # GET SELECTED ENGINE
    # --------------------------------------------------

    def get_selected_engine(self):

        for engine_id, button in self.engine_buttons.items():

            if button.isChecked():
                return engine_id

        return "nmap"

    # --------------------------------------------------
    # ENGINE SELECTION
    # --------------------------------------------------

    def on_engine_changed(self, engine=None):

        if engine is None:

            engine = self.get_selected_engine()

        self.nmap_group.setVisible(
            engine == "nmap"
        )

        self.dns_group.setVisible(
            engine == "dns"
        )

        self.subfinder_group.setVisible(
            engine == "subfinder"
        )

        self.httpx_group.setVisible(
            engine == "httpx"
        )

        button_text = {
            "nmap": "▶  Start Nmap Scan",
            "dns": "▶  Start DNS Discovery",
            "subfinder": "▶  Start Subfinder",
            "httpx": "▶  Start HTTPX",
        }

        self.start_button.setText(
            button_text.get(
                engine,
                "▶  Start Scan"
            )
        )

        self.on_scan_mode_changed()

    # --------------------------------------------------
    # NMAP SCAN MODE
    # --------------------------------------------------

    def on_scan_mode_changed(self, index=None):

        is_port_scan = (
            self.get_selected_engine() == "nmap"
            and self.scan_mode_combo.currentData() == "port_scan"
        )

        self.ports_label.setVisible(
            is_port_scan
        )

        self.ports_input.setVisible(
            is_port_scan
        )

    # --------------------------------------------------
    # START SCAN
    # --------------------------------------------------

    def start_scan(self):

        if self.worker is not None:
            return

        program_name = self.program_combo.currentData()

        if not program_name:

            QMessageBox.warning(
                self,
                "Missing Scope",
                "Please select a saved scope configuration."
            )

            return

        try:

            self.current_scope = load_scope(
                program_name
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Scope Error",
                str(error)
            )

            return

        engine = self.get_selected_engine()

        self.logs_output.clear()
        self.results_output.clear()

        self.active_engine = engine

        self.add_log(
            "[INFO] Starting reconnaissance operation..."
        )

        self.add_log(
            f"[INFO] Program: {program_name}"
        )

        # --------------------------------------------------
        # NMAP
        # --------------------------------------------------

        if engine == "nmap":

            target = self.target_input.text().strip()

            if not target:

                QMessageBox.warning(
                    self,
                    "Missing Target",
                    "Please enter an IPv4 target."
                )

                return

            scan_mode = self.scan_mode_combo.currentData()

            ports = None

            if scan_mode == "port_scan":

                ports = self.ports_input.text().strip()

                if not ports:

                    QMessageBox.warning(
                        self,
                        "Missing Ports",
                        "Please enter the ports to scan."
                    )

                    return

            self.add_log(
                "[INFO] Engine: Nmap"
            )

            self.add_log(
                f"[INFO] Target: {target}"
            )

            self.worker = NmapWorker(
                target=target,
                program_name=program_name,
                scan_mode=scan_mode,
                ports=ports
            )

        # --------------------------------------------------
        # DNS
        # --------------------------------------------------

        elif engine == "dns":

            domain = self.domain_input.text().strip()

            if not domain:

                QMessageBox.warning(
                    self,
                    "Missing Domain",
                    "Please enter a domain name."
                )

                return

            self.add_log(
                "[INFO] Engine: DNS Discovery"
            )

            self.add_log(
                f"[INFO] Domain: {domain}"
            )

            self.worker = DNSWorker(
                domain=domain,
                program_name=program_name
            )

        # --------------------------------------------------
        # SUBFINDER
        # --------------------------------------------------

        elif engine == "subfinder":

            domain = (
                self.subfinder_domain_input.text().strip()
            )

            if not domain:

                QMessageBox.warning(
                    self,
                    "Missing Domain",
                    "Please enter a root domain."
                )

                return

            self.add_log(
                "[INFO] Engine: Subfinder"
            )

            self.add_log(
                f"[INFO] Root Domain: {domain}"
            )

            self.add_log(
                "[INFO] Mode: Passive Enumeration"
            )

            self.add_log(
                "[INFO] Scope authorization will be checked before execution."
            )

            self.worker = SubfinderWorker(
                domain=domain,
                program_name=program_name
            )

        # --------------------------------------------------
        # HTTPX
        # --------------------------------------------------

        elif engine == "httpx":

            subfinder_file = (
                self.subfinder_file_combo.currentData()
            )

            if not subfinder_file:

                QMessageBox.warning(
                    self,
                    "Missing Subfinder Results",
                    "Run Subfinder first or select an existing result file."
                )

                return

            if not Path(subfinder_file).is_file():

                QMessageBox.warning(
                    self,
                    "Invalid Result File",
                    "The selected Subfinder file does not exist."
                )

                return

            self.add_log(
                "[INFO] Engine: ProjectDiscovery HTTPX"
            )

            self.add_log(
                f"[INFO] Input File: {Path(subfinder_file).name}"
            )

            self.add_log(
                "[INFO] Checking HTTP probing authorization..."
            )

            self.add_log(
                "[INFO] Threads: 5 | Rate Limit: 5/sec"
            )

            self.add_log(
                "[INFO] Automatic redirect following: Disabled"
            )

            self.worker = HTTPXWorker(
                program_name=program_name,
                subfinder_file=subfinder_file
            )

        else:

            QMessageBox.warning(
                self,
                "Invalid Engine",
                "Please select a valid reconnaissance engine."
            )

            return

        # --------------------------------------------------
        # START WORKER
        # --------------------------------------------------

        self.status_label.setText(
            "Operation is running..."
        )

        self.progress_bar.show()

        self.start_button.setEnabled(False)
        self.program_combo.setEnabled(False)

        for button in self.engine_buttons.values():
            button.setEnabled(False)

        self.worker.scan_completed.connect(
            self.on_scan_completed
        )

        self.worker.scan_failed.connect(
            self.on_scan_failed
        )

        self.worker.finished.connect(
            self.on_worker_finished
        )

        self.worker.start()

    # --------------------------------------------------
    # SCAN COMPLETED
    # --------------------------------------------------

    def on_scan_completed(self, result, output_path):

        self.status_label.setText(
            "Operation completed successfully."
        )

        self.add_log(
            "[SUCCESS] Operation completed."
        )

        self.add_log(
            f"[SUCCESS] Results saved: {output_path}"
        )

        if self.active_engine == "subfinder":

            self.add_log(
                f"[INFO] Discovered: {result.get('discovered_count', 0)}"
            )

            self.add_log(
                f"[INFO] In scope: {result.get('in_scope_count', 0)}"
            )

            self.add_log(
                f"[INFO] Out of scope: {result.get('out_of_scope_count', 0)}"
            )

            self.refresh_subfinder_files()

            index = self.subfinder_file_combo.findData(
                output_path
            )

            if index >= 0:

                self.subfinder_file_combo.setCurrentIndex(
                    index
                )

        elif self.active_engine == "httpx":

            self.add_log(
                f"[INFO] Input targets: {result.get('input_count', 0)}"
            )

            self.add_log(
                f"[INFO] Authorized targets: {result.get('authorized_count', 0)}"
            )

            self.add_log(
                f"[INFO] Rejected targets: {result.get('rejected_count', 0)}"
            )

            self.add_log(
                f"[INFO] Responsive targets: {result.get('responsive_count', 0)}"
            )

        self.results_output.setPlainText(
            json.dumps(
                result,
                indent=4,
                ensure_ascii=False
            )
        )

    # --------------------------------------------------
    # SCAN FAILED
    # --------------------------------------------------

    def on_scan_failed(self, error):

        self.status_label.setText(
            "Operation failed."
        )

        self.add_log(
            f"[ERROR] {error}"
        )

        QMessageBox.critical(
            self,
            "ReconX Error",
            error
        )

    # --------------------------------------------------
    # WORKER FINISHED
    # --------------------------------------------------

    def on_worker_finished(self):

        self.progress_bar.hide()

        self.start_button.setEnabled(True)
        self.program_combo.setEnabled(True)

        for button in self.engine_buttons.values():
            button.setEnabled(True)

        self.worker = None
