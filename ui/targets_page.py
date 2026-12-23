
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QFormLayout,
    QGroupBox,
    QLabel,
    QLineEdit,
    QTextEdit,
    QCheckBox,
    QPushButton,
    QMessageBox,
    QFrame,
    QScrollArea,
    QSizePolicy,
)

from PySide6.QtCore import Qt

from core.managers.scope_manager import create_scope


class TargetsPage(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)

        self.setup_ui()

    # --------------------------------------------------
    # UI HELPERS
    # --------------------------------------------------

    def create_section(self, title, description):

        group = QGroupBox(title)
        layout = QVBoxLayout(group)

        layout.setContentsMargins(18, 20, 18, 18)
        layout.setSpacing(10)

        info = QLabel(description)
        info.setObjectName("Subtitle")
        info.setWordWrap(True)

        layout.addWidget(info)

        return group, layout

    def create_text_area(self, placeholder, height=110):

        field = QTextEdit()
        field.setPlaceholderText(placeholder)
        field.setMinimumHeight(height)
        field.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Preferred
        )

        return field

    def create_line_input(self, placeholder):

        field = QLineEdit()
        field.setPlaceholderText(placeholder)
        field.setMinimumHeight(42)
        field.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed
        )

        return field

    # --------------------------------------------------
    # UI SETUP
    # --------------------------------------------------

    def setup_ui(self):

        main_layout = QVBoxLayout(self)

        main_layout.setContentsMargins(
            30, 24, 30, 24
        )

        main_layout.setSpacing(14)

        # --------------------------------------------------
        # PAGE HEADER
        # --------------------------------------------------

        header_layout = QVBoxLayout()
        header_layout.setSpacing(6)

        title = QLabel("Targets & Scope")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Define authorized assets, testing boundaries, "
            "and permitted reconnaissance activities."
        )

        subtitle.setObjectName("Subtitle")
        subtitle.setWordWrap(True)

        header_layout.addWidget(title)
        header_layout.addWidget(subtitle)

        main_layout.addLayout(header_layout)

        # --------------------------------------------------
        # SCROLL AREA
        # --------------------------------------------------

        scroll = QScrollArea()

        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )

        content = QWidget()

        content_layout = QVBoxLayout(content)

        content_layout.setContentsMargins(
            4, 12, 12, 12
        )

        content_layout.setSpacing(18)

        # --------------------------------------------------
        # 01 - PROGRAM DETAILS
        # --------------------------------------------------

        program_group, program_layout = self.create_section(
            "01  |  Program Details",
            "Create an identifiable configuration for an authorized "
            "security testing program."
        )

        program_form = QFormLayout()

        program_form.setSpacing(12)
        program_form.setLabelAlignment(
            Qt.AlignmentFlag.AlignLeft
        )

        program_form.setFieldGrowthPolicy(
            QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow
        )

        program_label = QLabel("Program Name")

        self.program_input = self.create_line_input(
            "Example: Authorized_Test"
        )

        program_form.addRow(
            program_label,
            self.program_input
        )

        program_layout.addLayout(program_form)

        content_layout.addWidget(program_group)

        # --------------------------------------------------
        # 02 - IN-SCOPE ASSETS
        # --------------------------------------------------

        targets_group, targets_layout = self.create_section(
            "02  |  In-Scope Assets",
            "Specify the domains, IP addresses, or network ranges "
            "explicitly authorized for security testing. "
            "Enter one asset per line."
        )

        self.targets_input = self.create_text_area(
            "example.com\n"
            "192.168.1.10\n"
            "192.168.1.0/24",
            125
        )

        targets_layout.addWidget(
            self.targets_input
        )

        content_layout.addWidget(targets_group)

        # --------------------------------------------------
        # 03 - WILDCARD DOMAINS
        # --------------------------------------------------

        wildcard_group, wildcard_layout = self.create_section(
            "03  |  Wildcard Domains",
            "Add explicitly authorized wildcard domains. "
            "Only assets covered by the saved scope will be eligible "
            "for reconnaissance."
        )

        self.wildcard_input = self.create_text_area(
            "*.example.com",
            85
        )

        wildcard_layout.addWidget(
            self.wildcard_input
        )

        content_layout.addWidget(wildcard_group)

        # --------------------------------------------------
        # 04 - OUT-OF-SCOPE ASSETS
        # --------------------------------------------------

        excluded_group, excluded_layout = self.create_section(
            "04  |  Out-of-Scope Assets",
            "List domains, IP addresses, or networks that must be "
            "excluded from reconnaissance and scanning activities."
        )

        self.excluded_input = self.create_text_area(
            "admin.example.com\n"
            "192.168.1.50",
            85
        )

        excluded_layout.addWidget(
            self.excluded_input
        )

        content_layout.addWidget(excluded_group)

        # --------------------------------------------------
        # 05 - SCANNING PERMISSIONS
        # --------------------------------------------------

        permissions_group, permissions_layout = self.create_section(
            "05  |  Scanning Permissions",
            "Define which reconnaissance and scanning activities "
            "are permitted for this program. Operations must comply "
            "with these permissions."
        )

        # Permission cards

        permissions_grid = QHBoxLayout()
        permissions_grid.setSpacing(12)

        self.active_checkbox = QCheckBox(
            "Active Scanning"
        )

        self.host_discovery_checkbox = QCheckBox(
            "Host Discovery"
        )

        self.http_checkbox = QCheckBox(
            "HTTP/HTTPS Probing"
        )

        for checkbox in (
            self.active_checkbox,
            self.host_discovery_checkbox,
            self.http_checkbox
        ):

            checkbox.setMinimumHeight(42)
            checkbox.setCursor(
                Qt.CursorShape.PointingHandCursor
            )

            permissions_grid.addWidget(
                checkbox,
                1
            )

        permissions_layout.addLayout(
            permissions_grid
        )

        # Allowed ports

        ports_separator = QFrame()

        ports_separator.setFrameShape(
            QFrame.Shape.HLine
        )

        ports_separator.setFrameShadow(
            QFrame.Shadow.Plain
        )

        permissions_layout.addWidget(
            ports_separator
        )

        ports_label = QLabel(
            "Allowed TCP Ports"
        )

        ports_label.setObjectName("FieldLabel")

        ports_description = QLabel(
            "Enter the ports permitted for active scanning, "
            "separated by commas."
        )

        ports_description.setObjectName("Subtitle")
        ports_description.setWordWrap(True)

        self.ports_input = self.create_line_input(
            "Example: 80, 443, 8080"
        )

        permissions_layout.addWidget(
            ports_label
        )

        permissions_layout.addWidget(
            ports_description
        )

        permissions_layout.addWidget(
            self.ports_input
        )

        content_layout.addWidget(
            permissions_group
        )

        # --------------------------------------------------
        # 06 - ACTIONS
        # --------------------------------------------------

        actions_layout = QHBoxLayout()

        actions_layout.setSpacing(12)

        self.save_button = QPushButton(
            "Save Scope Configuration"
        )

        self.save_button.setObjectName(
            "PrimaryButton"
        )

        self.save_button.setMinimumHeight(46)

        self.save_button.setMinimumWidth(230)

        self.save_button.setCursor(
            Qt.CursorShape.PointingHandCursor
        )

        self.save_button.clicked.connect(
            self.create_new_scope
        )

        actions_layout.addStretch()

        actions_layout.addWidget(
            self.save_button
        )

        content_layout.addLayout(
            actions_layout
        )

        # --------------------------------------------------
        # STATUS
        # --------------------------------------------------

        status_frame = QFrame()

        status_frame.setObjectName(
            "ScopeStatusFrame"
        )

        status_layout = QHBoxLayout(status_frame)

        status_layout.setContentsMargins(
            12, 9, 12, 9
        )

        self.status_label = QLabel(
            "Ready to create a new scope configuration."
        )

        self.status_label.setObjectName(
            "Subtitle"
        )

        self.status_label.setWordWrap(True)

        status_layout.addWidget(
            self.status_label
        )

        content_layout.addWidget(
            status_frame
        )

        content_layout.addStretch()

        scroll.setWidget(content)

        main_layout.addWidget(
            scroll,
            1
        )

    # --------------------------------------------------
    # INPUT HELPERS
    # --------------------------------------------------

    @staticmethod
    def get_lines(text):

        return [
            line.strip()
            for line in text.splitlines()
            if line.strip()
        ]

    def get_allowed_ports(self):

        raw_ports = self.ports_input.text().strip()

        if not raw_ports:
            return []

        ports = []

        for item in raw_ports.split(","):

            item = item.strip()

            if not item.isdigit():

                raise ValueError(
                    f"Invalid port value: {item}"
                )

            port = int(item)

            if not 1 <= port <= 65535:

                raise ValueError(
                    f"Port must be between 1 and 65535: {port}"
                )

            ports.append(port)

        return sorted(set(ports))

    # --------------------------------------------------
    # CREATE SCOPE
    # --------------------------------------------------

    def create_new_scope(self):

        program_name = self.program_input.text().strip()

        allowed_targets = self.get_lines(
            self.targets_input.toPlainText()
        )

        wildcard_targets = self.get_lines(
            self.wildcard_input.toPlainText()
        )

        excluded_targets = self.get_lines(
            self.excluded_input.toPlainText()
        )

        active_scanning = (
            self.active_checkbox.isChecked()
        )

        host_discovery = (
            self.host_discovery_checkbox.isChecked()
        )

        http_probing = (
            self.http_checkbox.isChecked()
        )

        try:

            # Program name

            if not program_name:

                raise ValueError(
                    "Please enter a Program Name."
                )

            # In-scope assets

            if not allowed_targets:

                raise ValueError(
                    "Please enter at least one In-Scope Asset."
                )

            # Allowed ports

            allowed_ports = self.get_allowed_ports()

            if allowed_ports and not active_scanning:

                raise ValueError(
                    "Allowed Ports require Active Scanning "
                    "to be enabled."
                )

            if active_scanning and not allowed_ports:

                raise ValueError(
                    "Active Scanning requires at least one "
                    "Allowed Port."
                )

            # Create scope using existing manager

            create_scope(
                program_name=program_name,
                allowed_targets=allowed_targets,
                excluded_targets=excluded_targets,
                wildcard_targets=wildcard_targets,
                active_scanning=active_scanning,
                allowed_ports=allowed_ports,
                host_discovery=host_discovery,
                http_probing=http_probing,
            )

            # Success status

            self.status_label.setText(
                f"Scope configuration saved successfully: "
                f"{program_name}"
            )

            QMessageBox.information(
                self,
                "Scope Created",
                f"Scope '{program_name}' was created successfully.\n\n"
                "The configuration has been saved."
            )

        except Exception as error:

            self.status_label.setText(
                f"Configuration Error: {error}"
            )

            QMessageBox.critical(
                self,
                "Scope Creation Failed",
                str(error)
            )
