"""PySide6 main window - mirrors the original WPF layout and behaviour."""

import csv
import json
import os
import threading
import time

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices, QFont
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStatusBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..common import bus_root
from ..runner import worker_entry
from ..targets import get_mc_instances, get_mc_launchers, get_mc_processes

_ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
_CHECK_SVG = os.path.join(_ASSETS, "check.svg").replace("\\", "/")

_SEV_BG = {
    "Critical": "#F6AFAF",
    "High": "#FBC184",
    "Medium": "#FFE45C",
    "Low": "#A6D0F8",
}
_SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
_RISK_COLORS = {
    "Critical": ("#F6AFAF", "#8E1F14"),
    "High": ("#FBC184", "#7A3E05"),
    "Medium": ("#FFE45C", "#5C4A09"),
    "Low": ("#A6D0F8", "#1E4E7A"),
    "Clean": ("#BEE3C8", "#1F5A33"),
}


def _stylesheet():
    return f"""
    * {{
        font-family: "Segoe UI Variable Text", "Segoe UI", "Noto Sans", "DejaVu Sans";
        font-size: 13px;
        color: #101828;
    }}
    QMainWindow, QWidget#Central {{ background: #F6F7F9; }}
    QFrame#Header {{ background: #FFFFFF; border-bottom: 1px solid #E4E7EC; }}
    QFrame#LeftPanel {{ background: #FFFFFF; border-right: 1px solid #E4E7EC; }}
    QFrame#StatusFrame {{ background: #FFFFFF; border-top: 1px solid #E4E7EC; }}
    QFrame#ResultsCard {{ background: #FFFFFF; border: 1px solid #E4E7EC; border-radius: 4px; }}
    QLabel#Logo {{
        background: #1B1F24; color: #FFFFFF; border-radius: 5px;
        font-size: 14px; font-weight: 600;
    }}
    QLabel#TitleLabel {{ font-size: 15px; font-weight: 600; color: #101828; }}
    QLabel#SubtitleLabel {{ font-size: 11px; color: #667085; }}
    QLabel#AuthorLabel {{ font-size: 10px; color: #98A2B3; }}
    QLabel#SectionLabel {{
        font-size: 11px; font-weight: 600; color: #667085;
    }}
    QLabel#FieldLabel {{ font-size: 12px; color: #344054; }}
    QLabel#MutedNote {{ font-size: 11px; color: #667085; }}
    QLabel#CountText {{ font-size: 12px; color: #667085; }}
    QLabel#StatusText {{ font-size: 12px; color: #475467; }}
    QLabel#RiskTitle {{ font-size: 10px; font-weight: 600; color: #667085; }}
    QLabel#RiskText {{ font-size: 13px; font-weight: 600; color: #101828; }}

    QPushButton {{
        background: #FFFFFF; color: #344054; border: 1px solid #D0D5DD;
        border-radius: 4px; padding: 5px 10px; font-size: 12px;
    }}
    QPushButton:hover {{ background: #F4F6F8; }}
    QPushButton:pressed {{ background: #E9EDF2; }}
    QPushButton:disabled {{ color: #98A2B3; background: #F9FAFB; border-color: #E4E7EC; }}
    QPushButton#PrimaryBtn {{
        background: #2B6CB0; color: #FFFFFF; border: 1px solid #2B6CB0;
        border-radius: 4px; padding: 9px 12px; font-size: 13px; font-weight: 600;
    }}
    QPushButton#PrimaryBtn:hover {{ background: #245C96; border-color: #245C96; }}
    QPushButton#PrimaryBtn:pressed {{ background: #1E4E80; border-color: #1E4E80; }}
    QPushButton#PrimaryBtn:disabled {{ background: #B9CDE3; border-color: #B9CDE3; color: #FFFFFF; }}

    QLineEdit, QComboBox {{
        background: #FFFFFF; border: 1px solid #D0D5DD; border-radius: 4px;
        padding: 4px 7px; min-height: 20px; color: #101828;
    }}
    QLineEdit:focus, QComboBox:focus {{ border-color: #2B6CB0; }}
    QLineEdit#PathBox {{ font-size: 11px; color: #475467; background: #FFFFFF; }}
    QComboBox QAbstractItemView {{
        background: #FFFFFF; border: 1px solid #D0D5DD;
        selection-background-color: #EAF2FB; selection-color: #101828;
        outline: 0;
    }}
    QComboBox::drop-down {{ border: none; width: 20px; }}

    QCheckBox {{ color: #344054; spacing: 8px; padding: 2px 0; }}
    QCheckBox:disabled {{ color: #98A2B3; }}
    QCheckBox::indicator {{
        width: 14px; height: 14px; border: 1px solid #98A2B3;
        border-radius: 3px; background: #FFFFFF;
    }}
    QCheckBox::indicator:checked {{
        background: #FFFFFF; border-color: #2B6CB0;
        image: url("{_CHECK_SVG}");
    }}
    QCheckBox::indicator:disabled {{ background: #F2F4F7; border-color: #D0D5DD; }}

    QWidget#LeftInner {{ background: transparent; }}
    QScrollArea {{ border: none; background: transparent; }}
    QScrollArea > QWidget > QWidget {{ background: transparent; }}
    QScrollBar:vertical {{ background: transparent; width: 10px; margin: 0; }}
    QScrollBar::handle:vertical {{ background: #D0D5DD; border-radius: 5px; min-height: 24px; }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}

    QTabWidget::pane {{ border: none; background: #FFFFFF; }}
    QTabBar::tab {{
        background: transparent; color: #475467; padding: 7px 12px;
        font-size: 12px; border: none; margin-right: 2px;
    }}
    QTabBar::tab:selected {{
        color: #101828; font-weight: 600; border-bottom: 2px solid #2B6CB0;
    }}

    QTableWidget {{
        background: #FFFFFF; border: none; gridline-color: #F0F2F5;
        font-size: 12px; outline: 0;
        selection-background-color: #E8F0F9; selection-color: #101828;
    }}
    QHeaderView {{ background: #FAFBFC; }}
    QHeaderView::section {{
        background: #FAFBFC; color: #667085; font-size: 11px; font-weight: 600;
        padding: 0 8px; border: none; border-bottom: 1px solid #E4E7EC;
        height: 28px; text-align: left;
    }}
    QPlainTextEdit#ActivityBox {{
        background: #FFFFFF; color: #344054; border: none;
        font-family: "Consolas", "Cascadia Mono", "DejaVu Sans Mono", monospace;
        font-size: 12px;
    }}
    QProgressBar {{
        background: #E4E7EC; border: none; border-radius: 2px;
    }}
    QProgressBar::chunk {{ background: #2B6CB0; border-radius: 2px; }}
    """


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CheatDetector")
        self.resize(1200, 780)
        self.setMinimumSize(1000, 620)
        self.setStyleSheet(_stylesheet())

        self.is_admin = os.geteuid() == 0
        self.bus = None
        self.bus_root = bus_root()
        self.findings = []
        self.log_seen = 0
        self.find_seen = 0
        self.suppress = False
        self.custom_path = ""
        self.last_good_launcher = ""
        self.worker_thread = None
        self.cancel_event = None
        self.scan_worker_done = False

        self._build_ui()

        self.timer = QTimer(self)
        self.timer.setInterval(400)
        self.timer.timeout.connect(self._on_tick)

        self._apply_chrome()
        self._populate_launchers()
        self._update_instances()
        self._update_processes()

        self.count_text.setText("Ready - no scan yet")
        self.status_text.setText(
            "Ready (root)"
            if self.is_admin
            else "Ready (limited - run as root for full deleted-file recovery)"
        )

    # ------------------------------------------------------------ UI build
    def _build_ui(self):
        central = QWidget()
        central.setObjectName("Central")
        self.setCentralWidget(central)

        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        outer.addWidget(self._build_header())

        body = QWidget()
        body_layout = QHBoxLayout(body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(0)
        body_layout.addWidget(self._build_left_panel())
        body_layout.addWidget(self._build_results(), 1)
        outer.addWidget(body, 1)

        outer.addWidget(self._build_status())

    def _build_header(self):
        header = QFrame()
        header.setObjectName("Header")
        lay = QHBoxLayout(header)
        lay.setContentsMargins(18, 12, 18, 12)
        lay.setSpacing(0)

        logo = QLabel("M")
        logo.setObjectName("Logo")
        logo.setFixedSize(28, 28)
        logo.setAlignment(Qt.AlignCenter)
        lay.addWidget(logo)
        lay.addSpacing(10)

        titles = QVBoxLayout()
        titles.setContentsMargins(0, 0, 0, 0)
        titles.setSpacing(0)
        title = QLabel("CheatDetector")
        title.setObjectName("TitleLabel")
        subtitle = QLabel("Local artefact, process and memory review")
        subtitle.setObjectName("SubtitleLabel")
        author = QLabel("by Frisky (Discord: axolotl_officialyt) & Opencode")
        author.setObjectName("AuthorLabel")
        titles.addWidget(title)
        titles.addWidget(subtitle)
        titles.addWidget(author)
        lay.addLayout(titles)
        lay.addStretch(1)

        self.admin_badge = QFrame()
        self.admin_badge_layout = QHBoxLayout(self.admin_badge)
        self.admin_badge_layout.setContentsMargins(8, 3, 8, 3)
        self.admin_text = QLabel("Checking elevation...")
        self.admin_text.setStyleSheet("font-size: 11px;")
        self.admin_badge_layout.addWidget(self.admin_text)
        lay.addWidget(self.admin_badge)
        lay.addSpacing(8)

        self.export_btn = QPushButton("Export CSV")
        self.export_btn.clicked.connect(self._export_csv)
        lay.addWidget(self.export_btn)
        lay.addSpacing(8)

        self.open_folder_btn = QPushButton("Results folder")
        self.open_folder_btn.clicked.connect(self._open_results_folder)
        lay.addWidget(self.open_folder_btn)

        return header

    def _section_label(self, text):
        lbl = QLabel(text)
        lbl.setObjectName("SectionLabel")
        lbl.setContentsMargins(0, 16, 0, 6)
        return lbl

    def _field_label(self, text):
        lbl = QLabel(text)
        lbl.setObjectName("FieldLabel")
        lbl.setContentsMargins(0, 8, 0, 3)
        return lbl

    def _build_left_panel(self):
        panel = QFrame()
        panel.setObjectName("LeftPanel")
        panel.setFixedWidth(352)
        pl = QVBoxLayout(panel)
        pl.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        inner = QWidget()
        inner.setObjectName("LeftInner")
        v = QVBoxLayout(inner)
        v.setContentsMargins(16, 4, 16, 16)
        v.setSpacing(0)

        v.addWidget(self._section_label("TARGET"))

        v.addWidget(self._field_label("Launcher"))
        self.launcher_box = QComboBox()
        v.addWidget(self.launcher_box)

        v.addWidget(self._field_label("Instance / version"))
        self.instance_box = QComboBox()
        self.instance_box.setEditable(True)
        v.addWidget(self.instance_box)

        v.addWidget(self._field_label("Game directory"))
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        self.path_box = QLineEdit()
        self.path_box.setObjectName("PathBox")
        self.path_box.setReadOnly(True)
        row.addWidget(self.path_box, 1)
        self.browse_btn = QPushButton("...")
        self.browse_btn.setFixedWidth(30)
        self.browse_btn.clicked.connect(self._browse)
        row.addWidget(self.browse_btn)
        v.addLayout(row)

        v.addWidget(self._field_label("Running process"))
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        self.process_box = QComboBox()
        row.addWidget(self.process_box, 1)
        self.refresh_proc = QPushButton("Refresh")
        self.refresh_proc.clicked.connect(self._refresh_processes)
        row.addWidget(self.refresh_proc)
        v.addLayout(row)

        v.addWidget(self._section_label("CHECKS"))

        self.chk_instance = QCheckBox(
            "Game directory, logs, mods, version JSON"
        )
        self.chk_instance.setChecked(True)
        v.addWidget(self.chk_instance)

        self.chk_process = QCheckBox(
            "Process command line and loaded modules"
        )
        self.chk_process.setChecked(True)
        v.addWidget(self.chk_process)

        self.chk_memory = QCheckBox("Memory signature scan")
        self.chk_memory.setChecked(True)
        v.addWidget(self.chk_memory)

        self.chk_deep = QCheckBox("Deep memory strings (slow, noisy)")
        self.chk_deep.setContentsMargins(20, 2, 0, 4)
        v.addWidget(self.chk_deep)

        self.chk_histogram = QCheckBox("Class histogram (slow)")
        self.chk_histogram.setContentsMargins(20, 2, 0, 4)
        v.addWidget(self.chk_histogram)

        self.chk_ntfs = QCheckBox("Deleted-file recovery (Trash, open files)")
        self.chk_ntfs.setChecked(True)
        self.chk_ntfs.setToolTip(
            "Trash metadata, unlinked files still held open by processes; "
            "all-user and deleted-inode view when running as root"
        )
        v.addWidget(self.chk_ntfs)

        self.chk_full_mft = QCheckBox("Full ext deleted-inode scan (root, slow)")
        self.chk_full_mft.setContentsMargins(20, 2, 0, 4)
        self.chk_full_mft.setToolTip(
            "Runs debugfs lsdel on mounted ext2/3/4 filesystems (requires root)"
        )
        v.addWidget(self.chk_full_mft)

        self.chk_prefetch = QCheckBox("Shell and recent-file history")
        self.chk_prefetch.setChecked(True)
        v.addWidget(self.chk_prefetch)

        self.chk_loose = QCheckBox("Downloads, Temp, Desktop, archives")
        self.chk_loose.setChecked(True)
        v.addWidget(self.chk_loose)

        btn_row = QHBoxLayout()
        btn_row.setContentsMargins(0, 16, 0, 0)
        btn_row.setSpacing(8)
        self.scan_btn = QPushButton("Scan")
        self.scan_btn.setObjectName("PrimaryBtn")
        self.scan_btn.clicked.connect(self._start_scan)
        btn_row.addWidget(self.scan_btn, 1)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._cancel_scan)
        btn_row.addWidget(self.cancel_btn)
        v.addLayout(btn_row)

        note = QLabel(
            "Everything runs locally. Findings are advisory - review before acting."
        )
        note.setObjectName("MutedNote")
        note.setWordWrap(True)
        note.setContentsMargins(0, 12, 0, 0)
        v.addWidget(note)

        v.addStretch(1)
        scroll.setWidget(inner)
        pl.addWidget(scroll)

        # signals (after widgets exist)
        self.launcher_box.currentIndexChanged.connect(self._on_launcher_changed)
        self.instance_box.currentIndexChanged.connect(self._on_instance_changed)
        self.instance_box.activated.connect(self._on_instance_changed)
        self.instance_box.lineEdit().editingFinished.connect(
            self._on_instance_edit_finished
        )
        self.process_box.currentIndexChanged.connect(self._on_process_changed)

        return panel

    def _build_results(self):
        right = QWidget()
        lay = QVBoxLayout(right)
        lay.setContentsMargins(16, 14, 16, 10)
        lay.setSpacing(0)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 10)
        top.setSpacing(0)

        self.risk_badge = QFrame()
        self.risk_badge.setObjectName("RiskBadge")
        rb = QHBoxLayout(self.risk_badge)
        rb.setContentsMargins(10, 5, 10, 5)
        rb.setSpacing(0)
        risk_title = QLabel("RISK")
        risk_title.setObjectName("RiskTitle")
        rb.addWidget(risk_title)
        rb.addSpacing(6)
        self.risk_text = QLabel("-")
        self.risk_text.setObjectName("RiskText")
        rb.addWidget(self.risk_text)
        top.addWidget(self.risk_badge)

        self.count_text = QLabel("No scan yet")
        self.count_text.setObjectName("CountText")
        self.count_text.setContentsMargins(12, 0, 0, 0)
        top.addWidget(self.count_text, 1)

        self.filter_box = QComboBox()
        self.filter_box.setFixedWidth(180)
        self.filter_box.addItems(
            [
                "All severities",
                "Low and worse",
                "Medium and worse",
                "High and worse",
                "Critical only",
                "Info only",
            ]
        )
        self.filter_box.currentIndexChanged.connect(self._rebuild_grid)
        top.addWidget(self.filter_box, 0, Qt.AlignRight)
        lay.addLayout(top)

        card = QFrame()
        card.setObjectName("ResultsCard")
        card.setStyleSheet("QFrame#ResultsCard { background: #FFFFFF; }")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(1, 1, 1, 1)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["SEV", "W", "CATEGORY", "FINDING", "EVIDENCE", "SOURCE"]
        )
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.ExtendedSelection)
        self.table.setShowGrid(True)
        self.table.setGridStyle(Qt.SolidLine)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(25)
        self.table.horizontalHeader().setFixedHeight(28)
        self.table.horizontalHeader().setDefaultAlignment(
            Qt.AlignLeft | Qt.AlignVCenter
        )
        self.table.setWordWrap(False)
        self.table.setSortingEnabled(False)
        self.table.setHorizontalScrollMode(QTableWidget.ScrollPerPixel)
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.Fixed)
        hh.setSectionResizeMode(1, QHeaderView.Fixed)
        hh.setSectionResizeMode(2, QHeaderView.Fixed)
        hh.setSectionResizeMode(3, QHeaderView.Interactive)
        hh.setSectionResizeMode(4, QHeaderView.Interactive)
        hh.setSectionResizeMode(5, QHeaderView.Fixed)
        self.table.setColumnWidth(0, 82)
        self.table.setColumnWidth(1, 42)
        self.table.setColumnWidth(2, 105)
        self.table.setColumnWidth(5, 95)
        self.table.setColumnWidth(3, 220)
        self.table.setColumnWidth(4, 290)
        self.tabs.addTab(self.table, "Findings")

        self.activity = QPlainTextEdit()
        self.activity.setObjectName("ActivityBox")
        self.activity.setReadOnly(True)
        self.activity.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.activity.setViewportMargins(10, 8, 10, 8)
        self.tabs.addTab(self.activity, "Activity")

        cl.addWidget(self.tabs)
        lay.addWidget(card, 1)
        return right

    def _build_status(self):
        frame = QFrame()
        frame.setObjectName("StatusFrame")
        lay = QHBoxLayout(frame)
        lay.setContentsMargins(16, 7, 16, 7)
        lay.setSpacing(0)
        self.status_text = QLabel("Ready")
        self.status_text.setObjectName("StatusText")
        self.status_text.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        lay.addWidget(self.status_text, 1)
        self.busy_bar = QProgressBar()
        self.busy_bar.setFixedSize(160, 4)
        self.busy_bar.setRange(0, 0)
        self.busy_bar.setTextVisible(False)
        self.busy_bar.setVisible(False)
        lay.addWidget(self.busy_bar, 0, Qt.AlignVCenter)
        return frame

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._layout_columns()

    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(0, self._layout_columns)

    def _layout_columns(self):
        try:
            w = self.table.viewport().width()
        except Exception:
            return
        fixed = 82 + 42 + 105 + 95
        rest = max(120, w - fixed)
        c3 = int(rest * 1.3 / 3.0)
        self.table.setColumnWidth(3, c3)
        self.table.setColumnWidth(4, rest - c3)

    # ------------------------------------------------------------ chrome
    def _apply_chrome(self):
        if self.is_admin:
            self.admin_text.setText("Running as root - deep recovery on")
            self.admin_text.setStyleSheet("font-size: 11px; color: #24603A;")
            self.admin_badge.setStyleSheet(
                "QFrame#AdminBadge { background: #EAF4EC; border: 1px solid #BFDCC6; border-radius: 3px; }"
            )
            self.admin_badge.setObjectName("AdminBadge")
        else:
            self.admin_text.setText("Not root - deep recovery off")
            self.admin_text.setStyleSheet("font-size: 11px; color: #8A5A00;")
            self.admin_badge.setStyleSheet(
                "QFrame#AdminBadge { background: #FFF4E5; border: 1px solid #F2C88B; border-radius: 3px; }"
            )
            self.admin_badge.setObjectName("AdminBadge")
            self.chk_full_mft.setEnabled(False)
        self.admin_badge.layout().setContentsMargins(8, 3, 8, 3)

    # ------------------------------------------------------------ launchers
    def _populate_launchers(self):
        try:
            launchers = get_mc_launchers()
        except Exception:
            launchers = []
        self.launcher_box.blockSignals(True)
        self.launcher_box.clear()
        for l in launchers:
            self.launcher_box.addItem(l["Label"], l)
        self.launcher_box.blockSignals(False)
        if self.launcher_box.count() > 0:
            self.launcher_box.setCurrentIndex(0)

    def _select_folder(self, initial):
        start = initial if initial and os.path.isdir(initial) else os.path.expanduser("~")
        folder = QFileDialog.getExistingDirectory(
            self,
            "Select the Minecraft game directory - the folder that contains logs/ and mods/",
            start,
            QFileDialog.ShowDirsOnly,
        )
        return folder or None

    def _update_instances(self):
        if self.suppress:
            return
        self.suppress = True
        try:
            self.instance_box.blockSignals(True)
            self.instance_box.clear()
            sel = self.launcher_box.currentData()
            if sel and sel.get("Id") == "custom":
                if self.custom_path and os.path.isdir(self.custom_path):
                    name = os.path.basename(os.path.normpath(self.custom_path))
                    self.instance_box.addItem(
                        name,
                        {
                            "Name": name,
                            "Path": self.custom_path,
                            "Launcher": "custom",
                        },
                    )
                    self.instance_box.setCurrentIndex(0)
            elif sel:
                for i in get_mc_instances(sel["Id"]):
                    self.instance_box.addItem(i["Name"], i)
                if self.instance_box.count() > 0:
                    self.instance_box.setCurrentIndex(0)
                    self.last_good_launcher = sel["Id"]
            self.instance_box.blockSignals(False)
        finally:
            self.suppress = False
        picked = self.instance_box.currentData()
        if picked and picked.get("Path"):
            self.path_box.setText(picked["Path"])

    def _on_launcher_changed(self, _idx):
        sel = self.launcher_box.currentData()
        if sel and sel.get("Id") == "custom":
            QTimer.singleShot(0, self._prompt_custom)
            return
        self._update_instances()

    def _prompt_custom(self):
        folder = self._select_folder(self.custom_path)
        if folder:
            self.custom_path = folder
            self._update_instances()
            self.status_text.setText(f"Custom game directory: {folder}")
        elif self.custom_path:
            self._update_instances()
            self.status_text.setText(f"Custom game directory: {self.custom_path}")
        else:
            self.suppress = True
            self.instance_box.clear()
            self.instance_box.blockSignals(False)
            self.suppress = False
            self.path_box.setText("")
            prev = self.last_good_launcher
            if prev:
                for i in range(self.launcher_box.count()):
                    data = self.launcher_box.itemData(i)
                    if data and data.get("Id") == prev:
                        self.launcher_box.setCurrentIndex(i)
                        break
            self.status_text.setText(
                "Custom: press Browse to pick the folder that contains logs/ and mods/"
            )

    def _on_instance_changed(self, _idx):
        if self.suppress:
            return
        sel = self.instance_box.currentData()
        if sel and sel.get("Path"):
            self.path_box.setText(sel["Path"])

    def _on_instance_edit_finished(self):
        if self.suppress:
            return
        sel = self.instance_box.currentData()
        if sel and sel.get("Path"):
            self.path_box.setText(sel["Path"])
            return
        t = self.instance_box.currentText().strip()
        if not t:
            return
        if os.path.isdir(t):
            self.path_box.setText(os.path.realpath(t))
            return
        l = self.launcher_box.currentData()
        if l and l.get("Root"):
            cand = os.path.join(l["Root"], t)
            if os.path.isdir(cand):
                self.path_box.setText(os.path.realpath(cand))

    def _browse(self):
        folder = self._select_folder(self.path_box.text())
        if folder:
            self.custom_path = folder
            self.path_box.setText(folder)
            l = self.launcher_box.currentData()
            if l and l.get("Id") == "custom":
                self._update_instances()
            self.status_text.setText(f"Game directory: {folder}")

    def _update_processes(self):
        self.suppress = True
        try:
            self.process_box.blockSignals(True)
            self.process_box.clear()
            try:
                procs = get_mc_processes()
            except Exception:
                procs = []
            for p in procs:
                self.process_box.addItem(p["Title"], p)
            self.process_box.blockSignals(False)
        finally:
            self.suppress = False

    def _refresh_processes(self):
        self._update_processes()
        self.status_text.setText(
            f"Found {self.process_box.count()} java process(es)"
        )

    def _on_process_changed(self, _idx):
        if self.suppress:
            return
        p = self.process_box.currentData()
        if p and p.get("GameDir"):
            if os.path.isdir(p["GameDir"]):
                self.path_box.setText(p["GameDir"])
            self.status_text.setText(f"Targeting PID {p['Pid']}")

    # ------------------------------------------------------------ results
    def _filter_pass(self, f):
        rank = _SEV_RANK.get(str(f.get("Severity", "")), 0)
        idx = self.filter_box.currentIndex()
        if idx == 1:
            return rank >= 1
        if idx == 2:
            return rank >= 2
        if idx == 3:
            return rank >= 3
        if idx == 4:
            return rank >= 4
        if idx == 5:
            return rank == 0
        return True

    def _make_item(self, text, severity):
        item = QTableWidgetItem(str(text if text is not None else ""))
        item.setFlags(Qt.ItemIsSelectable | Qt.ItemIsEnabled)
        bg = _SEV_BG.get(str(severity))
        if bg:
            from PySide6.QtGui import QColor

            item.setBackground(QColor(bg))
        return item

    def _append_row(self, f):
        from PySide6.QtGui import QColor

        row = self.table.rowCount()
        self.table.insertRow(row)
        values = [
            f.get("Severity", ""),
            f.get("Weight", ""),
            f.get("Category", ""),
            f.get("Title", ""),
            f.get("Evidence", ""),
            f.get("Source", ""),
        ]
        tip = str(f.get("Path") or "")
        bg = _SEV_BG.get(str(f.get("Severity", "")))
        for col, val in enumerate(values):
            item = self._make_item(val, f.get("Severity", ""))
            if bg:
                item.setBackground(QColor(bg))
            if tip:
                item.setToolTip(tip)
            self.table.setItem(row, col, item)
        return row

    def _rebuild_grid(self, *_args):
        self.table.setRowCount(0)
        ordered = sorted(
            self.findings, key=lambda x: int(x.get("Weight", 0) or 0), reverse=True
        )
        for f in ordered:
            if self._filter_pass(f):
                self._append_row(f)

    def _add_ui_finding(self, f):
        self.findings.append(f)
        if self._filter_pass(f):
            row = self._append_row(f)
            self.table.scrollToItem(
                self.table.item(row, 0), QTableWidget.PositionAtBottom
            )

    def _set_risk(self, risk, score):
        from PySide6.QtGui import QColor

        bg, fg = _RISK_COLORS.get(risk, ("#F2F4F7", "#101828"))
        self.risk_badge.setStyleSheet(
            f"QFrame#RiskBadge {{ background: {bg}; border-radius: 4px; border: none; }}"
        )
        self.risk_text.setStyleSheet(
            f"font-size: 13px; font-weight: 600; color: {fg};"
        )
        self.risk_text.setText(f"{risk} ({score})")

        # Colour the tabs' active indicator/text by the current severity.
        if risk in _RISK_COLORS:
            tab_fg = fg
        elif risk in ("Running", "Unknown"):
            tab_fg = "#2B6CB0" if risk == "Running" else "#475467"
        else:
            tab_fg = "#475467"
        self.tabs.tabBar().setTabTextColor(0, QColor(tab_fg))
        self.tabs.tabBar().setStyleSheet(
            "QTabBar::tab {"
            " background: transparent; color: #475467; padding: 7px 12px;"
            " font-size: 12px; border: none; margin-right: 2px;"
            "}"
            "QTabBar::tab:selected {"
            f" color: {tab_fg}; font-weight: 600;"
            f" border-bottom: 2px solid {tab_fg};"
            "}"
        )

    # ------------------------------------------------------------ bus I/O
    def _read_new_log(self):
        if not self.bus:
            return
        p = os.path.join(self.bus, "run.log")
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            return
        if len(lines) <= self.log_seen:
            return
        new = lines[self.log_seen :]
        self.log_seen = len(lines)
        text = "\n".join(line for line in new if line.strip())
        if text:
            self.activity.appendPlainText(text)
            try:
                bar = self.activity.verticalScrollBar()
                bar.setValue(bar.maximum())
            except Exception:
                pass
        if new:
            last = new[-1]
            if last:
                self.status_text.setText(last)

    def _read_new_findings(self):
        if not self.bus:
            return
        p = os.path.join(self.bus, "findings.jsonl")
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            return
        while self.find_seen < len(lines):
            line = lines[self.find_seen]
            if not line.strip():
                self.find_seen += 1
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                break
            self.find_seen += 1
            if isinstance(obj, dict):
                self._add_ui_finding(obj)

    # ------------------------------------------------------------ scan
    def _resolve_target(self):
        t = self.path_box.text().strip()
        if t and os.path.exists(t):
            return os.path.realpath(t)
        return None

    def _complete_scan(self, reason):
        self.timer.stop()
        self.busy_bar.setVisible(False)
        self.scan_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)

        th = self.worker_thread
        self.worker_thread = None
        if th is not None and not th.is_alive():
            # failed worker (fatal error) leaves no summary
            pass
        self._read_new_log()
        self._read_new_findings()
        self._rebuild_grid()

        summary_path = os.path.join(self.bus, "summary.json") if self.bus else ""
        loaded = False
        if summary_path and os.path.isfile(summary_path):
            try:
                with open(summary_path, "r", encoding="utf-8") as f:
                    s = json.load(f)
                self._set_risk(s.get("Risk", "Unknown"), int(s.get("Score", 0)))
                self.count_text.setText(
                    f"{s.get('Total', 0)} findings - {s.get('Critical', 0)} critical - "
                    f"{s.get('High', 0)} high - {s.get('Medium', 0)} medium - "
                    f"{s.get('Low', 0)} low - {s.get('Seconds', 0)}s"
                )
                loaded = True
            except (OSError, ValueError, TypeError):
                loaded = False
        if not loaded:
            self.count_text.setText(f"{len(self.findings)} finding(s)")
            self._set_risk("Unknown", 0)
        if reason:
            self.status_text.setText(reason)

    def _on_tick(self):
        self._read_new_log()
        self._read_new_findings()
        if self.worker_thread is not None and not self.worker_thread.is_alive():
            reason = (
                "Scan cancelled"
                if (self.cancel_event is not None and self.cancel_event.is_set())
                else "Scan complete"
            )
            self._complete_scan(reason)

    def _start_scan(self):
        instance_dir = self._resolve_target()
        proc = self.process_box.currentData()
        pid = int(proc["Pid"]) if proc else 0

        if not instance_dir and pid == 0:
            QMessageBox.information(
                self,
                "Nothing to scan",
                "Pick a game directory or a running Minecraft process first.",
            )
            return

        options = {
            "Instance": self.chk_instance.isChecked(),
            "Process": self.chk_process.isChecked() and pid > 0,
            "Memory": self.chk_memory.isChecked(),
            "DeepStrings": self.chk_deep.isChecked(),
            "Histogram": self.chk_histogram.isChecked(),
            "Deleted": True,
            "Ntfs": self.chk_ntfs.isChecked(),
            "FullMft": self.chk_full_mft.isChecked(),
            "Prefetch": self.chk_prefetch.isChecked(),
            "LooseFiles": self.chk_loose.isChecked(),
        }

        stamp = time.strftime("%Y%m%d-%H%M%S")
        self.bus = os.path.join(self.bus_root, stamp)
        try:
            os.makedirs(self.bus, exist_ok=True)
        except OSError as e:
            self.status_text.setText(f"Could not start job: {e}")
            return

        self.findings = []
        self.table.setRowCount(0)
        self.activity.clear()
        self.log_seen = 0
        self.find_seen = 0
        self.count_text.setText("Scanning...")
        self._set_risk("Running", 0)
        self.risk_text.setText("scanning")

        self.scan_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.busy_bar.setVisible(True)
        self.status_text.setText("Starting scan...")

        self.cancel_event = threading.Event()
        try:
            self.worker_thread = threading.Thread(
                target=worker_entry,
                args=(
                    instance_dir,
                    pid,
                    options,
                    self.bus,
                    self.is_admin,
                    self.cancel_event,
                ),
                daemon=True,
            )
            self.worker_thread.start()
        except Exception as e:  # noqa: BLE001
            self.status_text.setText(f"Could not start job: {e}")
            self.scan_btn.setEnabled(True)
            self.cancel_btn.setEnabled(False)
            self.busy_bar.setVisible(False)
            return
        self.timer.start()

    def _cancel_scan(self):
        if self.cancel_event is not None:
            self.cancel_event.set()
        if self.worker_thread is not None:
            self.worker_thread.join(timeout=0.2)
        self._complete_scan("Scan cancelled")

    # ------------------------------------------------------------ actions
    def _open_results_folder(self):
        try:
            os.makedirs(self.bus_root, exist_ok=True)
        except OSError:
            pass
        QDesktopServices.openUrl(QUrl.fromLocalFile(self.bus_root))

    def _export_csv(self):
        if not self.findings:
            QMessageBox.information(self, "Export", "Nothing to export yet.")
            return
        try:
            os.makedirs(self.bus_root, exist_ok=True)
            out = os.path.join(
                self.bus_root, "report-" + time.strftime("%Y%m%d-%H%M%S") + ".csv"
            )
            with open(out, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(
                    [
                        "Time",
                        "Severity",
                        "Weight",
                        "Category",
                        "Title",
                        "Evidence",
                        "Path",
                        "Source",
                    ]
                )
                for x in self.findings:
                    w.writerow(
                        [
                            x.get("Time", ""),
                            x.get("Severity", ""),
                            x.get("Weight", ""),
                            x.get("Category", ""),
                            x.get("Title", ""),
                            x.get("Evidence", ""),
                            x.get("Path", ""),
                            x.get("Source", ""),
                        ]
                    )
            QDesktopServices.openUrl(QUrl.fromLocalFile(out))
        except Exception as e:  # noqa: BLE001
            QMessageBox.warning(self, "Export failed", str(e))

    def closeEvent(self, event):
        if self.cancel_event is not None:
            self.cancel_event.set()
        super().closeEvent(event)
