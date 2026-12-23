
import json
from pathlib import Path

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QListWidget, QListWidgetItem, QFrame, QScrollArea, QSplitter,
    QGridLayout, QMessageBox,
)
from PySide6.QtCore import Qt, QSize


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCOPES_DIR = PROJECT_ROOT / "data" / "scopes"


class ScopeManagerPage(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)

        self.selected_scope = None

        self.setup_ui()
        self.load_scopes()

    # --------------------------------------------------
    # SETUP UI
    # --------------------------------------------------

    def setup_ui(self):

        main_layout = QVBoxLayout(self)

        main_layout.setContentsMargins(30, 25, 30, 25)
        main_layout.setSpacing(18)

        # HEADER

        header = QHBoxLayout()
        title_area = QVBoxLayout()

        title = QLabel("Scope Manager")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Manage and inspect your saved scope configurations."
        )
        subtitle.setObjectName("Subtitle")

        title_area.addWidget(title)
        title_area.addWidget(subtitle)

        header.addLayout(title_area)
        header.addStretch()

        self.count_label = QLabel("Saved Scopes: 0")
        self.count_label.setObjectName("SectionTitle")

        refresh_button = QPushButton("↻  Refresh")
        refresh_button.setObjectName("PrimaryButton")
        refresh_button.clicked.connect(self.load_scopes)

        header.addWidget(self.count_label)
        header.addWidget(refresh_button)

        main_layout.addLayout(header)

        # MAIN SPLITTER

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)

        # --------------------------------------------------
        # LEFT PANEL
        # --------------------------------------------------

        left_panel = QFrame()
        left_panel.setObjectName("ContentCard")
        left_panel.setMinimumWidth(270)

        left_layout = QVBoxLayout(left_panel)

        left_layout.setContentsMargins(16, 18, 16, 16)
        left_layout.setSpacing(12)

        list_title = QLabel("Saved Configurations")
        list_title.setObjectName("SectionTitle")

        list_description = QLabel(
            "Select a scope to view its details. "
            "Use Delete to remove a saved configuration."
        )
        list_description.setObjectName("Subtitle")
        list_description.setWordWrap(True)

        self.scope_list = QListWidget()

        self.scope_list.setSpacing(8)

        self.scope_list.currentItemChanged.connect(
            self.on_scope_selected
        )

        left_layout.addWidget(list_title)
        left_layout.addWidget(list_description)
        left_layout.addWidget(self.scope_list, 1)

        # --------------------------------------------------
        # RIGHT PANEL
        # --------------------------------------------------

        right_panel = QFrame()
        right_panel.setObjectName("ContentCard")
        right_panel.setMinimumWidth(400)

        right_layout = QVBoxLayout(right_panel)

        right_layout.setContentsMargins(20, 18, 20, 18)
        right_layout.setSpacing(14)

        details_header = QHBoxLayout()

        details_title = QLabel("Scope Overview")
        details_title.setObjectName("SectionTitle")

        self.scope_status = QLabel("No Scope Selected")
        self.scope_status.setObjectName("Subtitle")

        details_header.addWidget(details_title)
        details_header.addStretch()
        details_header.addWidget(self.scope_status)

        right_layout.addLayout(details_header)

        self.details_scroll = QScrollArea()

        self.details_scroll.setWidgetResizable(True)
        self.details_scroll.setFrameShape(
            QFrame.Shape.NoFrame
        )

        self.details_content = QWidget()

        self.details_layout = QVBoxLayout(
            self.details_content
        )

        self.details_layout.setContentsMargins(5, 5, 5, 5)
        self.details_layout.setSpacing(14)

        self.details_scroll.setWidget(
            self.details_content
        )

        right_layout.addWidget(
            self.details_scroll,
            1
        )

        splitter.addWidget(left_panel)
        splitter.addWidget(right_panel)

        splitter.setSizes([360, 750])

        main_layout.addWidget(splitter, 1)

        self.clear_details()

    # --------------------------------------------------
    # CREATE SCOPE ROW
    # --------------------------------------------------

    def create_scope_row(self, file_path):

        item = QListWidgetItem()

        item.setData(
            Qt.ItemDataRole.UserRole,
            str(file_path)
        )

        # Increased row height to prevent button clipping
        item.setSizeHint(QSize(10, 72))

        row = QWidget()
        row.setMinimumHeight(68)

        row_layout = QHBoxLayout(row)

        row_layout.setContentsMargins(
            10, 6, 12, 6
        )

        row_layout.setSpacing(10)

        # Scope name

        name_label = QLabel(file_path.stem)

        name_label.setToolTip(file_path.name)
        name_label.setWordWrap(False)

        name_label.setStyleSheet("""
            QLabel {
                color: #E5EDF8;
                font-size: 13px;
                font-weight: 600;
                background: transparent;
                border: none;
                padding: 2px;
            }
        """)

        # Delete button

        delete_button = QPushButton("Delete")

        delete_button.setCursor(
            Qt.CursorShape.PointingHandCursor
        )

        delete_button.setFixedSize(84, 36)

        delete_button.setStyleSheet("""
            QPushButton {
                color: #FCA5A5;
                background-color: #3A202B;
                border: 1px solid #9B4052;
                border-radius: 7px;
                padding: 0px;
                margin: 0px;
                font-size: 13px;
                font-weight: 600;
            }

            QPushButton:hover {
                color: #FFFFFF;
                background-color: #542532;
                border: 1px solid #EF6478;
            }

            QPushButton:pressed {
                background-color: #702B3D;
                border: 1px solid #F87171;
            }
        """)

        delete_button.clicked.connect(
            lambda checked=False, path=str(file_path):
            self.delete_scope(path)
        )

        row_layout.addWidget(name_label, 1)

        row_layout.addWidget(
            delete_button,
            0,
            Qt.AlignmentFlag.AlignVCenter
        )

        self.scope_list.addItem(item)

        self.scope_list.setItemWidget(
            item,
            row
        )

    # --------------------------------------------------
    # CREATE DETAILS SECTION
    # --------------------------------------------------

    def create_section(self, title, content):

        section = QFrame()
        section.setObjectName("StatCard")

        layout = QVBoxLayout(section)

        layout.setContentsMargins(
            15, 13, 15, 13
        )

        layout.setSpacing(9)

        heading = QLabel(title)
        heading.setObjectName("SectionTitle")

        body = QLabel(str(content))
        body.setWordWrap(True)

        body.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        layout.addWidget(heading)
        layout.addWidget(body)

        return section

    # --------------------------------------------------
    # LOAD SCOPES
    # --------------------------------------------------

    def load_scopes(self):

        self.scope_list.clear()

        self.selected_scope = None

        self.clear_details()

        SCOPES_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        scope_files = sorted(
            SCOPES_DIR.glob("*.json"),
            key=lambda path: path.stat().st_mtime,
            reverse=True,
        )

        for file_path in scope_files:
            self.create_scope_row(file_path)

        self.count_label.setText(
            f"Saved Scopes: {len(scope_files)}"
        )

        if not scope_files:
            self.scope_status.setText(
                "No saved scopes"
            )

    # --------------------------------------------------
    # DELETE SCOPE
    # --------------------------------------------------

    def delete_scope(self, file_path):

        path = Path(file_path)

        if not path.exists():

            QMessageBox.warning(
                self,
                "Scope Not Found",
                "This scope file no longer exists. "
                "The list will be refreshed."
            )

            self.load_scopes()
            return

        answer = QMessageBox.question(
            self,
            "Confirm Scope Deletion",
            (
                "Are you sure you want to delete this "
                "saved scope?\n\n"
                f"{path.stem}\n\n"
                "This action cannot be undone."
            ),
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )

        if answer != QMessageBox.StandardButton.Yes:
            return

        try:

            path.unlink()

        except OSError as error:

            QMessageBox.critical(
                self,
                "Delete Failed",
                f"Could not delete the scope file:\n{error}"
            )

            return

        self.load_scopes()

        QMessageBox.information(
            self,
            "Scope Deleted",
            f"'{path.stem}' was deleted successfully."
        )

    # --------------------------------------------------
    # CLEAR DETAILS
    # --------------------------------------------------

    def clear_details(self):

        while self.details_layout.count():

            item = self.details_layout.takeAt(0)

            widget = item.widget()

            if widget is not None:
                widget.deleteLater()

            elif item.layout():
                self.clear_nested_layout(
                    item.layout()
                )

        empty_label = QLabel(
            "Select a saved scope from the list "
            "to view its configuration."
        )

        empty_label.setObjectName("Subtitle")
        empty_label.setWordWrap(True)

        empty_label.setAlignment(
            Qt.AlignmentFlag.AlignCenter
        )

        empty_label.setMinimumHeight(200)

        self.details_layout.addWidget(
            empty_label
        )

        self.scope_status.setText(
            "No Scope Selected"
        )

    @staticmethod
    def clear_nested_layout(layout):

        while layout.count():

            item = layout.takeAt(0)

            widget = item.widget()

            if widget is not None:
                widget.deleteLater()

            elif item.layout():

                ScopeManagerPage.clear_nested_layout(
                    item.layout()
                )

    # --------------------------------------------------
    # SCOPE SELECTION
    # --------------------------------------------------

    def on_scope_selected(self, current, previous):

        if current is None:

            self.selected_scope = None

            self.clear_details()
            return

        file_path = current.data(
            Qt.ItemDataRole.UserRole
        )

        try:

            with Path(file_path).open(
                "r",
                encoding="utf-8"
            ) as file:

                scope_data = json.load(file)

            if not isinstance(scope_data, dict):

                raise ValueError(
                    "Invalid scope JSON structure."
                )

            self.selected_scope = scope_data

            self.show_scope_details(
                scope_data
            )

        except (
            OSError,
            json.JSONDecodeError,
            ValueError
        ) as error:

            self.clear_details()

            self.scope_status.setText(
                "Loading Error"
            )

            error_label = QLabel(str(error))
            error_label.setWordWrap(True)

            self.details_layout.addWidget(
                error_label
            )

    # --------------------------------------------------
    # SHOW SCOPE DETAILS
    # --------------------------------------------------

    def show_scope_details(self, data):

        self.clear_details()

        program_name = data.get(
            "program_name",
            "Unknown"
        )

        created_at = data.get(
            "created_at",
            "Unknown"
        )

        allowed_targets = data.get(
            "allowed_targets",
            []
        )

        wildcard_targets = data.get(
            "wildcard_targets",
            []
        )

        excluded_targets = data.get(
            "excluded_targets",
            []
        )

        permissions = data.get(
            "permissions",
            {}
        )

        if not isinstance(permissions, dict):
            permissions = {}

        allowed_ports = permissions.get(
            "allowed_ports",
            []
        )

        # Program Information

        self.details_layout.addWidget(
            self.create_section(
                "Program Information",
                (
                    f"Program Name: {program_name}\n"
                    f"Created At: {created_at}"
                )
            )
        )

        # Target Summary

        self.details_layout.addWidget(
            self.create_section(
                "Target Summary",
                (
                    f"Allowed Targets: {len(allowed_targets)}\n"
                    f"Wildcard Targets: {len(wildcard_targets)}\n"
                    f"Excluded Targets: {len(excluded_targets)}"
                )
            )
        )

        # Targets Grid

        targets_grid = QGridLayout()
        targets_grid.setSpacing(12)

        for index, (title, values) in enumerate([
            ("Allowed Targets", allowed_targets),
            ("Wildcard Targets", wildcard_targets),
            ("Excluded Targets", excluded_targets),
        ]):

            content = (
                "\n".join(map(str, values))
                if isinstance(values, list) and values
                else "None"
            )

            targets_grid.addWidget(
                self.create_section(
                    title,
                    content
                ),
                index // 2,
                index % 2
            )

        self.details_layout.addLayout(
            targets_grid
        )

        # Permissions Grid

        permission_grid = QGridLayout()
        permission_grid.setSpacing(12)

        permission_items = [
            (
                "Active Scanning",
                permissions.get(
                    "active_scanning",
                    False
                )
            ),
            (
                "Host Discovery",
                permissions.get(
                    "host_discovery",
                    False
                )
            ),
            (
                "HTTP Probing",
                permissions.get(
                    "http_probing",
                    False
                )
            ),
        ]

        for index, (name, enabled) in enumerate(
            permission_items
        ):

            permission_grid.addWidget(
                self.create_section(
                    name,
                    "Enabled" if enabled else "Disabled"
                ),
                index // 2,
                index % 2
            )

        self.details_layout.addLayout(
            permission_grid
        )

        # Allowed Ports

        ports_text = (
            ", ".join(map(str, allowed_ports))
            if allowed_ports
            else "No ports configured"
        )

        self.details_layout.addWidget(
            self.create_section(
                "Allowed Ports",
                ports_text
            )
        )

        self.details_layout.addStretch()

        self.scope_status.setText(
            "Configuration Loaded"
        )
