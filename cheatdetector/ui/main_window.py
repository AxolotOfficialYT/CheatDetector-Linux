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

_STRINGS = {
    "en": {
        "subtitle": "Local artefact, process and memory review",
        "author": "by Frisky (Discord: axolotl_officialyt) & Opencode",
        "admin_root": "Running as root - deep recovery on",
        "admin_user": "Not root - deep recovery off",
        "export_csv": "Export CSV",
        "results_folder": "Results folder",
        "sec_target": "TARGET",
        "lbl_launcher": "Launcher",
        "lbl_instance": "Instance / version",
        "lbl_gamedir": "Game directory",
        "lbl_process": "Running process",
        "refresh": "Refresh",
        "sec_checks": "CHECKS",
        "chk_instance": "Game directory, logs, mods, version JSON",
        "chk_process": "Process command line and loaded modules",
        "chk_memory": "Memory signature scan",
        "chk_deep": "Deep memory strings (slow, noisy)",
        "chk_histogram": "Class histogram (slow)",
        "chk_ntfs": "Deleted-file recovery (Trash, open files)",
        "tip_ntfs": "Trash metadata, unlinked files still held open by processes; all-user and deleted-inode view when running as root",
        "chk_full_mft": "Full ext deleted-inode scan (root, slow)",
        "tip_full_mft": "Runs debugfs lsdel on mounted ext2/3/4 filesystems (requires root)",
        "chk_prefetch": "Shell and recent-file history",
        "chk_loose": "Downloads, Temp, Desktop, archives",
        "scan": "Scan",
        "cancel": "Cancel",
        "note": "Everything runs locally. Findings are advisory - review before acting.",
        "risk_title": "RISK",
        "filter": [
            "All severities",
            "Low and worse",
            "Medium and worse",
            "High and worse",
            "Critical only",
            "Info only",
        ],
        "tab_findings": "Findings",
        "tab_activity": "Activity",
        "cols": ["SEV", "W", "CATEGORY", "FINDING", "EVIDENCE", "SOURCE"],
        "sev": {
            "Critical": "Critical",
            "High": "High",
            "Medium": "Medium",
            "Low": "Low",
            "Info": "Info",
        },
        "cat": {},
        "risk": {
            "Critical": "Critical",
            "High": "High",
            "Medium": "Medium",
            "Low": "Low",
            "Clean": "Clean",
            "Unknown": "Unknown",
            "Running": "scanning",
        },
        "launcher_custom": "Custom folder...",
        "dialog_pick_title": "Select the Minecraft game directory - the folder that contains logs/ and mods/",
        "dialog_nothing_title": "Nothing to scan",
        "dialog_nothing_text": "Pick a game directory or a running Minecraft process first.",
        "export_title": "Export",
        "export_empty": "Nothing to export yet.",
        "export_failed": "Export failed",
        "count_none": "Ready - no scan yet",
        "count_scanning": "Scanning...",
        "count_summary": "{total} findings - {critical} critical - {high} high - {medium} medium - {low} low - {sec}s",
        "count_plain": "{n} finding(s)",
        "status_ready_root": "Ready (root)",
        "status_ready_limited": "Ready (limited - run as root for full deleted-file recovery)",
        "status_custom": "Custom game directory: {path}",
        "status_custom_hint": "Custom: press Browse to pick the folder that contains logs/ and mods/",
        "status_game_dir": "Game directory: {path}",
        "status_procs": "Found {n} java process(es)",
        "status_target": "Targeting PID {pid}",
        "status_starting": "Starting scan...",
        "status_start_failed": "Could not start job: {err}",
        "status_complete": "Scan complete",
        "status_cancelled": "Scan cancelled",
    },
    "pl": {
        "subtitle": "Lokalny przegląd plików, procesów i pamięci",
        "author": "od Frisky (Discord: axolotl_officialyt) & Opencode",
        "admin_root": "Root - pełne odzyskiwanie włączone",
        "admin_user": "Brak roota - pełne odzyskiwanie wyłączone",
        "export_csv": "Eksportuj CSV",
        "results_folder": "Folder wyników",
        "sec_target": "CEL",
        "lbl_launcher": "Launcher",
        "lbl_instance": "Instancja / wersja",
        "lbl_gamedir": "Katalog gry",
        "lbl_process": "Działający proces",
        "refresh": "Odśwież",
        "sec_checks": "SPRAWDZANIE",
        "chk_instance": "Katalog gry, logi, mody, JSON wersji",
        "chk_process": "Linia poleceń procesu i moduły",
        "chk_memory": "Skanowanie pamięci (sygnatury)",
        "chk_deep": "Głębokie skanowanie pamięci (wolne)",
        "chk_histogram": "Histogram klas (wolny)",
        "chk_ntfs": "Odzyskiwanie usuniętych plików",
        "tip_ntfs": "Metadane Kosza i pliki usunięte, ale wciąż otwarte przez procesy; pełny widok wszystkich użytkowników i inodów po uruchomieniu jako root",
        "chk_full_mft": "Pełny skan usuniętych inodów (root)",
        "tip_full_mft": "Uruchamia debugfs lsdel na zamontowanych systemach plików ext2/3/4 (wymaga roota)",
        "chk_prefetch": "Historia powłoki i ostatnich plików",
        "chk_loose": "Pobrane, Temp, Pulpit, archiwa",
        "scan": "Skanuj",
        "cancel": "Anuluj",
        "note": "Wszystko działa lokalnie. Ustalenia mają charakter pomocniczy - zweryfikuj je przed działaniem.",
        "risk_title": "RYZYKO",
        "filter": [
            "Wszystkie poziomy",
            "Niskie i wyższe",
            "Średnie i wyższe",
            "Wysokie i wyższe",
            "Tylko krytyczne",
            "Tylko informacyjne",
        ],
        "tab_findings": "Ustalenia",
        "tab_activity": "Aktywność",
        "cols": ["POZIOM", "WAGA", "KATEGORIA", "USTALENIE", "DOWÓD", "ŹRÓDŁO"],
        "sev": {
            "Critical": "Krytyczny",
            "High": "Wysoki",
            "Medium": "Średni",
            "Low": "Niski",
            "Info": "Informacja",
        },
        "cat": {
            "Mod": "Mod",
            "Agent": "Agent",
            "Injection": "Wstrzyknięcie",
            "Memory": "Pamięć",
            "Config": "Konfiguracja",
            "ResourcePack": "Paczka zasobów",
            "Log": "Dziennik",
            "Crash": "Awaria",
            "Module": "Moduł",
            "Info": "Info",
            "DeletedFile": "Usunięty plik",
            "Execution": "Historia",
            "File": "Plik",
            "Archive": "Archiwum",
            "Process": "Proces",
            "Executable": "Plik wykonywalny",
        },
        "risk": {
            "Critical": "Krytyczne",
            "High": "Wysokie",
            "Medium": "Średnie",
            "Low": "Niskie",
            "Clean": "Czyste",
            "Unknown": "Nieznane",
            "Running": "skanowanie",
        },
        "launcher_custom": "Własny folder...",
        "dialog_pick_title": "Wybierz katalog gry w Minecraft - folder zawierający logs/ i mods/",
        "dialog_nothing_title": "Brak celu skanowania",
        "dialog_nothing_text": "Najpierw wybierz katalog gry lub działający proces Minecraft.",
        "export_title": "Eksport",
        "export_empty": "Nie ma jeszcze czego wyeksportować.",
        "export_failed": "Eksport nie powiódł się",
        "count_none": "Gotowe - brak skanowania",
        "count_scanning": "Skanowanie...",
        "count_summary": "Ustalenia: {total} (krytyczne: {critical}, wysokie: {high}, średnie: {medium}, niskie: {low}) - {sec}s",
        "count_plain": "Ustalenia: {n}",
        "status_ready_root": "Gotowe (root)",
        "status_ready_limited": "Gotowe (ograniczone - uruchom jako root, aby włączyć pełne odzyskiwanie)",
        "status_custom": "Niestandardowy katalog gry: {path}",
        "status_custom_hint": "Niestandardowy: kliknij ..., aby wybrać folder zawierający logs/ i mods/",
        "status_game_dir": "Katalog gry: {path}",
        "status_procs": "Znaleziono procesy Java: {n}",
        "status_target": "Wybrany proces PID: {pid}",
        "status_starting": "Uruchamianie skanowania...",
        "status_start_failed": "Nie udało się uruchomić zadania: {err}",
        "status_complete": "Skanowanie zakończone",
        "status_cancelled": "Skanowanie anulowane",
    },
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
        self.lang = "en"
        self._risk_state = None
        self._count_state = ("none", {})
        self._status_state = (
            "status_ready_root" if self.is_admin else "status_ready_limited",
            {},
        )

        self._build_ui()

        self.timer = QTimer(self)
        self.timer.setInterval(400)
        self.timer.timeout.connect(self._on_tick)

        self._apply_chrome()
        self._populate_launchers()
        self._update_instances()
        self._update_processes()
        self._apply_language()
        self.lang_box.currentIndexChanged.connect(self._on_language_changed)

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
        self.subtitle_label = QLabel("Local artefact, process and memory review")
        self.subtitle_label.setObjectName("SubtitleLabel")
        self.author_label = QLabel("by Frisky (Discord: axolotl_officialyt) & Opencode")
        self.author_label.setObjectName("AuthorLabel")
        titles.addWidget(title)
        titles.addWidget(self.subtitle_label)
        titles.addWidget(self.author_label)
        lay.addLayout(titles)
        lay.addStretch(1)

        self.lang_box = QComboBox()
        self.lang_box.setFixedWidth(86)
        self.lang_box.addItems(["English", "Polski"])
        self.lang_box.setToolTip("Language / Język")
        lay.addWidget(self.lang_box)
        lay.addSpacing(8)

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

        self.sec_target = self._section_label("TARGET")
        v.addWidget(self.sec_target)

        self.lbl_launcher = self._field_label("Launcher")
        v.addWidget(self.lbl_launcher)
        self.launcher_box = QComboBox()
        v.addWidget(self.launcher_box)

        self.lbl_instance = self._field_label("Instance / version")
        v.addWidget(self.lbl_instance)
        self.instance_box = QComboBox()
        self.instance_box.setEditable(True)
        v.addWidget(self.instance_box)

        self.lbl_gamedir = self._field_label("Game directory")
        v.addWidget(self.lbl_gamedir)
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

        self.lbl_process = self._field_label("Running process")
        v.addWidget(self.lbl_process)
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        self.process_box = QComboBox()
        row.addWidget(self.process_box, 1)
        self.refresh_proc = QPushButton("Refresh")
        self.refresh_proc.clicked.connect(self._refresh_processes)
        row.addWidget(self.refresh_proc)
        v.addLayout(row)

        self.sec_checks = self._section_label("CHECKS")
        v.addWidget(self.sec_checks)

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

        self.note_label = QLabel(
            "Everything runs locally. Findings are advisory - review before acting."
        )
        self.note_label.setObjectName("MutedNote")
        self.note_label.setWordWrap(True)
        self.note_label.setContentsMargins(0, 12, 0, 0)
        v.addWidget(self.note_label)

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
        self.risk_title = QLabel("RISK")
        self.risk_title.setObjectName("RiskTitle")
        rb.addWidget(self.risk_title)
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

    # ------------------------------------------------------------ i18n
    def _t(self, key, **kwargs):
        val = _STRINGS[self.lang][key]
        if kwargs:
            try:
                return val.format(**kwargs)
            except (KeyError, IndexError, ValueError):
                return val
        return val

    def _display_severity(self, sev):
        sev = str(sev or "")
        return _STRINGS[self.lang]["sev"].get(sev, sev)

    def _display_category(self, cat):
        cat = str(cat or "")
        if self.lang == "en":
            return cat
        return _STRINGS["pl"]["cat"].get(cat, cat)

    def _display_risk(self, risk):
        risk = str(risk or "")
        return _STRINGS[self.lang]["risk"].get(risk, risk)

    def _set_status(self, key, **kwargs):
        self._status_state = (key, kwargs)
        self._render_status()

    def _render_status(self):
        key, kw = self._status_state
        if key == "raw":
            self.status_text.setText(kw.get("text", ""))
        else:
            self.status_text.setText(self._t(key, **kw))

    def _set_count(self, kind, **kwargs):
        self._count_state = (kind, kwargs)
        self._render_count()

    def _render_count(self):
        kind, kw = self._count_state
        if kind == "summary":
            s = kw.get("summary", {})
            self.count_text.setText(
                self._t(
                    "count_summary",
                    total=s.get("Total", 0),
                    critical=s.get("Critical", 0),
                    high=s.get("High", 0),
                    medium=s.get("Medium", 0),
                    low=s.get("Low", 0),
                    sec=s.get("Seconds", 0),
                )
            )
        elif kind == "plain":
            self.count_text.setText(self._t("count_plain", n=kw.get("n", 0)))
        else:
            self.count_text.setText(self._t("count_" + kind))

    def _on_language_changed(self, idx):
        self.lang = "pl" if idx == 1 else "en"
        self._apply_language()

    def _apply_language(self):
        t = self._t
        self.subtitle_label.setText(t("subtitle"))
        self.author_label.setText(t("author"))
        self.export_btn.setText(t("export_csv"))
        self.open_folder_btn.setText(t("results_folder"))
        self.sec_target.setText(t("sec_target"))
        self.lbl_launcher.setText(t("lbl_launcher"))
        self.lbl_instance.setText(t("lbl_instance"))
        self.lbl_gamedir.setText(t("lbl_gamedir"))
        self.lbl_process.setText(t("lbl_process"))
        self.refresh_proc.setText(t("refresh"))
        self.sec_checks.setText(t("sec_checks"))
        self.chk_instance.setText(t("chk_instance"))
        self.chk_process.setText(t("chk_process"))
        self.chk_memory.setText(t("chk_memory"))
        self.chk_deep.setText(t("chk_deep"))
        self.chk_histogram.setText(t("chk_histogram"))
        self.chk_ntfs.setText(t("chk_ntfs"))
        self.chk_ntfs.setToolTip(t("tip_ntfs"))
        self.chk_full_mft.setText(t("chk_full_mft"))
        self.chk_full_mft.setToolTip(t("tip_full_mft"))
        self.chk_prefetch.setText(t("chk_prefetch"))
        self.chk_loose.setText(t("chk_loose"))
        self.scan_btn.setText(t("scan"))
        self.cancel_btn.setText(t("cancel"))
        self.note_label.setText(t("note"))
        self.risk_title.setText(t("risk_title"))
        self.filter_box.blockSignals(True)
        for i, label in enumerate(t("filter")):
            self.filter_box.setItemText(i, label)
        self.filter_box.blockSignals(False)
        self.tabs.setTabText(0, t("tab_findings"))
        self.tabs.setTabText(1, t("tab_activity"))
        self.table.setHorizontalHeaderLabels(t("cols"))
        for i in range(self.launcher_box.count()):
            data = self.launcher_box.itemData(i)
            if data and data.get("Id") == "custom":
                self.launcher_box.setItemText(i, t("launcher_custom"))
        self._apply_chrome()
        self._rebuild_grid()
        self._render_count()
        self._render_status()
        if self._risk_state is not None:
            self._set_risk(*self._risk_state)

    # ------------------------------------------------------------ chrome
    def _apply_chrome(self):
        if self.is_admin:
            self.admin_text.setText(self._t("admin_root"))
            self.admin_text.setStyleSheet("font-size: 11px; color: #24603A;")
            self.admin_badge.setStyleSheet(
                "QFrame#AdminBadge { background: #EAF4EC; border: 1px solid #BFDCC6; border-radius: 3px; }"
            )
            self.admin_badge.setObjectName("AdminBadge")
        else:
            self.admin_text.setText(self._t("admin_user"))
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
            label = l["Label"]
            if l.get("Id") == "custom":
                label = self._t("launcher_custom")
            self.launcher_box.addItem(label, l)
        self.launcher_box.blockSignals(False)
        if self.launcher_box.count() > 0:
            self.launcher_box.setCurrentIndex(0)

    def _select_folder(self, initial):
        start = initial if initial and os.path.isdir(initial) else os.path.expanduser("~")
        folder = QFileDialog.getExistingDirectory(
            self,
            self._t("dialog_pick_title"),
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
            self._set_status("status_custom", path=folder)
        elif self.custom_path:
            self._update_instances()
            self._set_status("status_custom", path=self.custom_path)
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
            self._set_status("status_custom_hint")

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
            self._set_status("status_game_dir", path=folder)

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
        self._set_status("status_procs", n=self.process_box.count())

    def _on_process_changed(self, _idx):
        if self.suppress:
            return
        p = self.process_box.currentData()
        if p and p.get("GameDir"):
            if os.path.isdir(p["GameDir"]):
                self.path_box.setText(p["GameDir"])
            self._set_status("status_target", pid=p["Pid"])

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
            self._display_severity(f.get("Severity", "")),
            f.get("Weight", ""),
            self._display_category(f.get("Category", "")),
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

        self._risk_state = (risk, score)
        bg, fg = _RISK_COLORS.get(risk, ("#F2F4F7", "#101828"))
        self.risk_badge.setStyleSheet(
            f"QFrame#RiskBadge {{ background: {bg}; border-radius: 4px; border: none; }}"
        )
        self.risk_text.setStyleSheet(
            f"font-size: 13px; font-weight: 600; color: {fg};"
        )
        if risk == "Running":
            self.risk_text.setText(self._display_risk(risk))
        else:
            self.risk_text.setText(f"{self._display_risk(risk)} ({score})")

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
                self._status_state = ("raw", {"text": last})
                self._render_status()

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
                self._set_count("summary", summary=s)
                loaded = True
            except (OSError, ValueError, TypeError):
                loaded = False
        if not loaded:
            self._set_count("plain", n=len(self.findings))
            self._set_risk("Unknown", 0)
        if reason:
            self._set_status(reason)

    def _on_tick(self):
        self._read_new_log()
        self._read_new_findings()
        if self.worker_thread is not None and not self.worker_thread.is_alive():
            reason = (
                "status_cancelled"
                if (self.cancel_event is not None and self.cancel_event.is_set())
                else "status_complete"
            )
            self._complete_scan(reason)

    def _start_scan(self):
        instance_dir = self._resolve_target()
        proc = self.process_box.currentData()
        pid = int(proc["Pid"]) if proc else 0

        if not instance_dir and pid == 0:
            QMessageBox.information(
                self,
                self._t("dialog_nothing_title"),
                self._t("dialog_nothing_text"),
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
            self._set_status("status_start_failed", err=str(e))
            return

        self.findings = []
        self.table.setRowCount(0)
        self.activity.clear()
        self.log_seen = 0
        self.find_seen = 0
        self._set_count("scanning")
        self._set_risk("Running", 0)

        self.scan_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.busy_bar.setVisible(True)
        self._set_status("status_starting")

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
            self._set_status("status_start_failed", err=str(e))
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
        self._complete_scan("status_cancelled")

    # ------------------------------------------------------------ actions
    def _open_results_folder(self):
        try:
            os.makedirs(self.bus_root, exist_ok=True)
        except OSError:
            pass
        QDesktopServices.openUrl(QUrl.fromLocalFile(self.bus_root))

    def _export_csv(self):
        if not self.findings:
            QMessageBox.information(self, self._t("export_title"), self._t("export_empty"))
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
            QMessageBox.warning(self, self._t("export_failed"), str(e))

    def closeEvent(self, event):
        if self.cancel_event is not None:
            self.cancel_event.set()
        super().closeEvent(event)
