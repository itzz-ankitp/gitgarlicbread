"""Ghost Paper · Hall Watchdog - desktop console (PySide6 + pyqtgraph)."""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import sys
import time
from collections import deque
from pathlib import Path

import numpy as np
import pyqtgraph as pg
import pyqtgraph.exporters  # noqa: F401
from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontDatabase, QIcon
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMessageBox, QProgressBar, QPushButton,
    QSlider, QSpinBox, QSplitter, QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget,
)

from . import bandplan as bp
from .detect import Detector, Sweep
from .ledger import Ledger, b64e
from .scanners import BluetoothScanner, WifiScanner
from .sdr import TEST_TX_FREQ, TEST_TX_MAX_GAIN, RealSDR, SimSDR, SourceError, Sweeper

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
INK0, INK1, INK2, INK3 = "#0c0d0c", "#121413", "#191c1a", "#222623"
RULE, RULE2 = "#2a2e2b", "#3b403c"
PAPER, PAPER2, MUTED = "#e9e5db", "#bdb9ae", "#858278"
SEAL, VERIFY, AMBER, STEEL = "#e0533d", "#93c283", "#d9a441", "#82a6c6"

QSS = f"""
* {{ font-family: 'IBM Plex Sans', 'Noto Sans', 'DejaVu Sans'; font-size: 13px; color: {PAPER}; }}
QMainWindow, QWidget#root {{ background: {INK0}; }}
QFrame#panel {{ background: {INK1}; border: 1px solid {RULE}; border-radius: 2px; }}
QLabel#h {{ font-family: 'IBM Plex Mono','DejaVu Sans Mono'; font-size: 10.5px; letter-spacing: 2px; color: {PAPER2}; }}
QLabel#muted {{ color: {MUTED}; font-size: 12px; }}
QLabel#title {{ font-family: 'Instrument Serif','Noto Serif','DejaVu Serif'; font-size: 30px; }}
QLabel#chip {{ font-family: 'IBM Plex Mono','DejaVu Sans Mono'; font-size: 11px; padding: 3px 8px; border: 1px solid {RULE2}; border-radius: 2px; }}
QPushButton {{ background: {INK2}; border: 1px solid {RULE2}; border-radius: 2px; padding: 7px 12px; font-weight: 500; }}
QPushButton:hover {{ border-color: {PAPER2}; background: {INK3}; }}
QPushButton:disabled {{ color: {MUTED}; border-color: {RULE}; }}
QPushButton#primary {{ background: {PAPER}; color: {INK0}; border-color: {PAPER}; }}
QPushButton#seal {{ background: {SEAL}; color: #140805; border-color: {SEAL}; }}
QPushButton#primary:disabled, QPushButton#seal:disabled {{ background: {INK2}; color: {MUTED}; border-color: {RULE}; }}
QPushButton:checked {{ background: {SEAL}; color: #140805; border-color: {SEAL}; }}
QTableWidget, QListWidget {{ background: {INK1}; border: 0; gridline-color: {RULE}; font-size: 12.5px; }}
QTableWidget::item, QListWidget::item {{ padding: 4px; border-bottom: 1px solid {RULE}; }}
QTableWidget::item:selected, QListWidget::item:selected {{ background: {INK3}; }}
QHeaderView::section {{ background: {INK1}; color: {MUTED}; border: 0; border-bottom: 1px solid {RULE}; padding: 6px;
  font-family: 'IBM Plex Mono','DejaVu Sans Mono'; font-size: 10.5px; letter-spacing: 1px; }}
QTabWidget::pane {{ border: 1px solid {RULE}; background: {INK1}; }}
QTabBar::tab {{ background: {INK0}; color: {PAPER2}; padding: 7px 14px; border: 1px solid {RULE}; border-bottom: 0; margin-right: 2px;
  font-family: 'IBM Plex Mono','DejaVu Sans Mono'; font-size: 11px; }}
QTabBar::tab:selected {{ background: {INK1}; color: {PAPER}; border-top: 2px solid {SEAL}; }}
QLineEdit, QSpinBox, QDoubleSpinBox, QComboBox {{ background: {INK0}; border: 1px solid {RULE2}; border-radius: 2px; padding: 5px; }}
QProgressBar {{ background: {INK3}; border: 0; border-radius: 1px; height: 8px; text-align: right; color: {PAPER2}; font-size: 11px; }}
QProgressBar::chunk {{ background: {STEEL}; }}
QSlider::groove:horizontal {{ height: 4px; background: {INK3}; }}
QSlider::handle:horizontal {{ width: 12px; margin: -6px 0; background: {PAPER}; border-radius: 2px; }}
QSplitter::handle {{ background: {INK0}; }}
QScrollBar:vertical {{ background: {INK1}; width: 8px; }} QScrollBar::handle:vertical {{ background: {RULE2}; }}
"""


def load_fonts():
    fs = ROOT.parent / "frontend" / "node_modules" / "@fontsource"
    for pat in ["ibm-plex-sans/files/ibm-plex-sans-latin-400-normal.woff", "ibm-plex-sans/files/ibm-plex-sans-latin-500-normal.woff",
                "ibm-plex-mono/files/ibm-plex-mono-latin-400-normal.woff", "ibm-plex-mono/files/ibm-plex-mono-latin-500-normal.woff",
                "instrument-serif/files/instrument-serif-latin-400-normal.woff"]:
        p = fs / pat
        if p.exists():
            QFontDatabase.addApplicationFont(str(p))


def panel(title: str | None = None, right: QWidget | None = None) -> tuple[QFrame, QVBoxLayout]:
    f = QFrame()
    f.setObjectName("panel")
    v = QVBoxLayout(f)
    v.setContentsMargins(14, 12, 14, 12)
    v.setSpacing(8)
    if title:
        h = QHBoxLayout()
        lab = QLabel(title.upper())
        lab.setObjectName("h")
        h.addWidget(lab)
        h.addStretch()
        if right:
            h.addWidget(right)
        v.addLayout(h)
    return f, v


def chip(text: str, color: str = PAPER2) -> QLabel:
    l = QLabel(text)
    l.setObjectName("chip")
    l.setStyleSheet(f"color: {color}; border-color: {color};")
    return l


def set_chip(l: QLabel, text: str, color: str):
    l.setText(text)
    l.setStyleSheet(f"color: {color}; border-color: {color};")


def item(text, color=None, mono=False, align_right=False):
    it = QTableWidgetItem(str(text))
    if color:
        it.setForeground(QColor(color))
    if mono:
        it.setFont(QFont("IBM Plex Mono", 10))
    if align_right:
        it.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
    it.setFlags(it.flags() & ~Qt.ItemIsEditable)
    return it


class Bus(QObject):
    sweep = Signal(object)
    error = Signal(str)
    wifi = Signal()
    bt = Signal()


class Watchdog(QMainWindow):
    def __init__(self, simulate: bool = False, centre: str = "", exam: str = ""):
        super().__init__()
        self.setWindowTitle("Ghost Paper · Hall Watchdog")
        self.resize(1500, 940)
        self.bus = Bus()
        self.det = Detector()
        DATA.mkdir(parents=True, exist_ok=True)
        self.ledger = Ledger(DATA / "watchdog_ledger.jsonl")
        self.state = "IDLE"
        self.calib_target = 20
        self.calib_started = 0.0
        self.last: Sweep | None = None
        self.history = deque(maxlen=150)
        self.alerts: list[dict] = []
        self.recent_sources = deque(maxlen=50)
        self.wifi_alerted: set = set()
        self.bt_alerted: set = set()
        self.centre_code = centre
        self.exam_code = exam
        self.armed_at = None
        self.src = None
        self.source_note = ""
        self._open_source(simulate)
        self._build()
        self.bus.sweep.connect(self.on_sweep)
        self.bus.error.connect(self.on_error)
        self.bus.wifi.connect(self.refresh_wifi)
        self.bus.bt.connect(self.refresh_bt)
        self.sweeper = Sweeper(self.src, self.bus.sweep.emit, self.bus.error.emit)
        self.sweeper.start()
        self.wifi = WifiScanner(self.bus.wifi.emit)
        self.bt = BluetoothScanner(self.bus.bt.emit)
        if self.wifi.available:
            self.wifi.start()
        if self.bt.available:
            self.bt.start()
        self.clock = QTimer(self)
        self.clock.timeout.connect(self.tick)
        self.clock.start(1000)
        self._autodetect_key()
        self.log_event("WATCHDOG_STARTED", {"source": self.src.kind, "radio": self.src.label(), "bands": [b.key for b in bp.BANDS]})

    # ------------------------------------------------------------------ setup
    def _open_source(self, simulate: bool):
        if not simulate:
            try:
                self.src = RealSDR()
                return
            except Exception as e:
                self.source_note = f"SDR unavailable ({e}) - running simulated radio"
        self.src = SimSDR()

    def _build(self):
        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        outer = QVBoxLayout(root)
        outer.setContentsMargins(16, 12, 16, 12)
        outer.setSpacing(12)

        # header
        hdr = QHBoxLayout()
        mark = QLabel("◧")
        mark.setStyleSheet(f"color:{SEAL}; font-size: 26px;")
        hdr.addWidget(mark)
        t = QVBoxLayout()
        t.setSpacing(0)
        title = QLabel("Hall Watchdog")
        title.setObjectName("title")
        sub = QLabel("GHOST PAPER · RF / WIRELESS INTRUSION MONITOR")
        sub.setObjectName("h")
        t.addWidget(title)
        t.addWidget(sub)
        hdr.addLayout(t)
        hdr.addStretch()
        self.chip_src = chip(f"{self.src.kind} · {self.src.label()}", VERIFY if self.src.kind == "SDR" else AMBER)
        self.chip_state = chip("IDLE", PAPER2)
        self.chip_sweep = chip("sweep —")
        self.chip_temp = chip("LMS7 —")
        self.chip_key = chip("NO CENTRE KEY", MUTED)
        self.chip_clock = chip("")
        for c in (self.chip_src, self.chip_state, self.chip_sweep, self.chip_temp, self.chip_key, self.chip_clock):
            hdr.addWidget(c)
        outer.addLayout(hdr)
        if self.source_note:
            note = QLabel(self.source_note)
            note.setStyleSheet(f"color:{AMBER};")
            outer.addWidget(note)
        self.banner = QLabel("")
        self.banner.setVisible(False)
        self.banner.setAlignment(Qt.AlignCenter)
        self.banner.setStyleSheet(f"background:{SEAL}; color:#140805; font-weight:600; padding:6px; letter-spacing:1px;")
        outer.addWidget(self.banner)

        split = QSplitter(Qt.Horizontal)
        outer.addWidget(split, 1)
        left = QWidget()
        lv = QVBoxLayout(left)
        lv.setContentsMargins(0, 0, 0, 0)
        lv.setSpacing(12)
        split.addWidget(left)
        right = QWidget()
        rv = QVBoxLayout(right)
        rv.setContentsMargins(0, 0, 0, 0)
        rv.setSpacing(12)
        split.addWidget(right)
        split.setSizes([1000, 480])

        # spectrum + waterfall
        pg.setConfigOptions(antialias=True, background=INK1, foreground=MUTED)
        sp, spv = panel("Swept spectrum · max-hold vs calibrated baseline")
        self.plot = pg.PlotWidget()
        self.plot.setMinimumHeight(250)
        self.plot.showGrid(x=False, y=True, alpha=0.15)
        self.plot.setLabel("left", "dB (input-referred) / 250 kHz")
        self.plot.setMouseEnabled(x=True, y=False)
        nb = bp.total_bins()
        self.x = np.arange(nb)
        self.c_base = self.plot.plot(pen=pg.mkPen(MUTED, width=1))
        self.c_thr = self.plot.plot(pen=pg.mkPen(SEAL, width=1, style=Qt.DashLine))
        self.c_mean = self.plot.plot(pen=pg.mkPen(STEEL, width=1))
        self.c_max = self.plot.plot(pen=pg.mkPen(PAPER, width=1.2))
        self.hot_scatter = pg.ScatterPlotItem(size=6, brush=pg.mkBrush(SEAL), pen=None)
        self.plot.addItem(self.hot_scatter)
        ax = self.plot.getAxis("bottom")
        ax.setTicks([[]])
        start = 0
        for b in bp.BANDS:
            n = len(b.chunk_centres()) * bp.BINS_PER_CHUNK
            if start:
                self.plot.addItem(pg.InfiniteLine(pos=start - 0.5, angle=90, pen=pg.mkPen(RULE2, width=1)))
            lab = pg.TextItem(b.short + ("" if b.alerting else " · obs"), color=PAPER2 if b.alerting else MUTED, anchor=(0, 0))
            lab.setFont(QFont("IBM Plex Mono", 8))
            lab.setPos(start + 2, 2)
            self.plot.addItem(lab)
            start += n
        self.plot.setYRange(-120, 5)
        spv.addWidget(self.plot, 3)
        self.wf = pg.PlotWidget()
        self.wf.setMinimumHeight(150)
        self.wf.hideAxis("bottom")
        self.wf.setLabel("left", "time ↓")
        self.wf_img = pg.ImageItem()
        self.wf.addItem(self.wf_img)
        cmap = pg.ColorMap([0, 0.35, 0.7, 1.0], [QColor(INK1), QColor("#2b3a45"), QColor(AMBER), QColor(SEAL)])
        self.wf_img.setLookupTable(cmap.getLookupTable(0, 1, 256))
        self.wf.setXLink(self.plot)
        self.wf.invertY(True)
        spv.addWidget(self.wf, 2)
        lv.addWidget(sp, 5)

        # band tiles + BLE
        bands, bv = panel("Band status")
        grid = QGridLayout()
        grid.setSpacing(8)
        self.band_tiles = {}
        for i, b in enumerate(bp.BANDS):
            w = QFrame()
            w.setStyleSheet(f"background:{INK0}; border:1px solid {RULE}; border-radius:2px;")
            wv = QVBoxLayout(w)
            wv.setContentsMargins(10, 8, 10, 8)
            n = QLabel(b.name)
            n.setStyleSheet("border:0; font-weight:500;")
            s = QLabel("—")
            s.setStyleSheet(f"border:0; color:{MUTED}; font-family:'IBM Plex Mono'; font-size:11px;")
            hnt = QLabel(b.hint)
            hnt.setWordWrap(True)
            hnt.setStyleSheet(f"border:0; color:{MUTED}; font-size:11px;")
            wv.addWidget(n)
            wv.addWidget(s)
            wv.addWidget(hnt)
            grid.addWidget(w, i // 3, i % 3)
            self.band_tiles[b.key] = (w, s)
        bv.addLayout(grid)
        ble = QHBoxLayout()
        lab = QLabel("BLE ADVERTISING DUTY")
        lab.setObjectName("h")
        ble.addWidget(lab)
        self.ble_bars = {}
        for ch, f in bp.BLE_ADV.items():
            l = QLabel(f"ch{ch} {f / 1e6:.0f}")
            l.setObjectName("muted")
            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setFormat("%p%")
            ble.addWidget(l)
            ble.addWidget(bar, 1)
            self.ble_bars[ch] = bar
        bv.addLayout(ble)
        lv.addWidget(bands, 0)

        # controls
        ctl, cv = panel("Session")
        row = QHBoxLayout()
        self.in_centre = QLineEdit(self.centre_code)
        self.in_centre.setPlaceholderText("Centre code (e.g. C005)")
        self.in_exam = QLineEdit(self.exam_code)
        self.in_exam.setPlaceholderText("Exam code")
        row.addWidget(self.in_centre)
        row.addWidget(self.in_exam)
        cv.addLayout(row)
        row = QHBoxLayout()
        self.btn_cal = QPushButton("Calibrate empty hall")
        self.btn_cal.setObjectName("primary")
        self.btn_cal.clicked.connect(self.start_calibration)
        self.btn_arm = QPushButton("Arm")
        self.btn_arm.setObjectName("seal")
        self.btn_arm.setEnabled(False)
        self.btn_arm.clicked.connect(self.arm)
        self.btn_disarm = QPushButton("Disarm")
        self.btn_disarm.setEnabled(False)
        self.btn_disarm.clicked.connect(self.disarm)
        for b in (self.btn_cal, self.btn_arm, self.btn_disarm):
            row.addWidget(b)
        cv.addLayout(row)
        row = QHBoxLayout()
        row.addWidget(QLabel("Margin"))
        self.sp_margin = QDoubleSpinBox()
        self.sp_margin.setRange(4, 30)
        self.sp_margin.setValue(self.det.margin_db)
        self.sp_margin.setSuffix(" dB")
        self.sp_margin.valueChanged.connect(lambda v: setattr(self.det, "margin_db", v))
        row.addWidget(self.sp_margin)
        row.addWidget(QLabel("Persist"))
        self.sp_persist = QSpinBox()
        self.sp_persist.setRange(1, 4)
        self.sp_persist.setValue(self.det.persist)
        self.sp_persist.setSuffix(" of 4 sweeps")
        self.sp_persist.valueChanged.connect(lambda v: setattr(self.det, "persist", v))
        row.addWidget(self.sp_persist)
        row.addWidget(QLabel("RF gain"))
        self.sp_gain = QSpinBox()
        self.sp_gain.setRange(0, 60)
        self.sp_gain.setValue(int(self.src.gain))
        self.sp_gain.setSuffix(" dB")
        self.sp_gain.setToolTip("Manual RF gain override (auto-gain runs at each calibration)")
        self.sp_gain.valueChanged.connect(lambda v: self.sweeper.command(lambda s: s.set_gain(v)))
        row.addWidget(self.sp_gain)
        cv.addLayout(row)
        self.lbl_status = QLabel("Collect phones, close the hall, then calibrate. The baseline absorbs everything always present.")
        self.lbl_status.setObjectName("muted")
        self.lbl_status.setWordWrap(True)
        cv.addWidget(self.lbl_status)
        rv.addWidget(ctl)

        # alerts
        al, av = panel("Alerts")
        self.alert_list = QListWidget()
        av.addWidget(self.alert_list)
        rv.addWidget(al, 3)

        # tabs
        tabs = QTabWidget()
        self.tbl_em = self._table(["#", "Centre freq", "BW", "Δ over base", "Class", "Duty", "First seen"])
        tabs.addTab(self.tbl_em, "RF EMITTERS")
        self.tbl_wifi = self._table(["SSID", "BSSID", "Ch", "Signal", "Status", "Hotspot?"])
        tabs.addTab(self.tbl_wifi, "WI-FI")
        self.tbl_bt = self._table(["Name", "Address", "RSSI", "Status"])
        tabs.addTab(self.tbl_bt, "BLUETOOTH")
        tabs.addTab(self._redteam_tab(), "RED-TEAM TEST")
        tabs.addTab(self._link_tab(), "LEDGER & SYNC")
        rv.addWidget(tabs, 4)

    def _table(self, cols):
        t = QTableWidget(0, len(cols))
        t.setHorizontalHeaderLabels(cols)
        t.verticalHeader().setVisible(False)
        t.setSelectionBehavior(QAbstractItemView.SelectRows)
        t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        t.horizontalHeader().setStretchLastSection(True)
        t.setShowGrid(False)
        return t

    def _redteam_tab(self):
        w = QWidget()
        v = QVBoxLayout(w)
        info = QLabel(f"Transmit a low-power on-off-keyed test signal at {TEST_TX_FREQ / 1e6:.2f} MHz (433 MHz ISM, licence-exempt at low power) "
                      "from the SDR's TX port while RX keeps sweeping. Simulates a covert radio link inside the hall. "
                      f"TX gain is capped at {TEST_TX_MAX_GAIN:.0f} dB so the power coupled into the RX port stays far below its 0 dBm limit. "
                      "Every test is recorded in the ledger as RED_TEAM so it can be excluded from real findings.")
        info.setWordWrap(True)
        info.setObjectName("muted")
        v.addWidget(info)
        row = QHBoxLayout()
        self.btn_tx = QPushButton("Start test transmitter")
        self.btn_tx.setCheckable(True)
        self.btn_tx.toggled.connect(self.toggle_tx)
        row.addWidget(self.btn_tx)
        row.addWidget(QLabel("TX gain"))
        self.sl_tx = QSlider(Qt.Horizontal)
        self.sl_tx.setRange(0, int(TEST_TX_MAX_GAIN))
        self.sl_tx.setValue(10)
        self.lbl_tx = QLabel("10 dB")
        self.sl_tx.valueChanged.connect(lambda v: self.lbl_tx.setText(f"{v} dB"))
        row.addWidget(self.sl_tx, 1)
        row.addWidget(self.lbl_tx)
        v.addLayout(row)
        if self.src.kind == "SIM":
            lab = QLabel("SIMULATED RADIO · INJECT SIGNALS")
            lab.setObjectName("h")
            v.addWidget(lab)
            row = QHBoxLayout()
            for k, name in [("bluetooth", "Bluetooth earpiece"), ("hotspot", "Phone hotspot"), ("uplink", "4G uplink")]:
                cb = QCheckBox(name)
                cb.toggled.connect(lambda on, k=k: self._inject(k, on))
                row.addWidget(cb)
            v.addLayout(row)
        v.addStretch()
        return w

    def _link_tab(self):
        w = QWidget()
        v = QVBoxLayout(w)
        row = QHBoxLayout()
        b = QPushButton("Load centre key…")
        b.clicked.connect(self.pick_key)
        row.addWidget(b)
        self.lbl_key = QLabel("Events are hash-chained; load this hall's enrolled WATCHDOG key to sign them (pendrive is auto-detected). Monitoring cannot be armed without it.")
        self.lbl_key.setObjectName("muted")
        self.lbl_key.setWordWrap(True)
        row.addWidget(self.lbl_key, 1)
        v.addLayout(row)
        row = QHBoxLayout()
        self.in_api = QLineEdit(os.environ.get("GP_API_URL", "http://127.0.0.1:8000"))
        self.in_user = QLineEdit()
        self.in_user.setPlaceholderText("centre username")
        self.in_pw = QLineEdit()
        self.in_pw.setPlaceholderText("password")
        self.in_pw.setEchoMode(QLineEdit.Password)
        for x in (self.in_api, self.in_user, self.in_pw):
            row.addWidget(x)
        v.addLayout(row)
        row = QHBoxLayout()
        b = QPushButton("Verify ledger")
        b.clicked.connect(self.verify_ledger)
        row.addWidget(b)
        b = QPushButton("Sync to Ghost Paper")
        b.clicked.connect(self.sync)
        row.addWidget(b)
        b = QPushButton("Export evidence pack")
        b.setObjectName("primary")
        b.clicked.connect(self.export)
        row.addWidget(b)
        v.addLayout(row)
        self.tbl_ledger = self._table(["Seq", "Type", "Time", "Hash", "Signed"])
        v.addWidget(self.tbl_ledger, 1)
        self.refresh_ledger()
        return w

    # ------------------------------------------------------------------ state machine
    def start_calibration(self):
        self.det.reset()
        self.state = "CALIBRATING"
        self.calib_started = time.time()
        self.alerts.clear()
        self.alert_list.clear()
        self.wifi_alerted.clear()
        self.bt_alerted.clear()
        self.btn_arm.setEnabled(False)
        self.btn_cal.setEnabled(False)
        self.lbl_status.setText(f"Calibrating: setting per-band gain, then recording {self.calib_target} sweeps and ≥20 s of Wi-Fi/Bluetooth presence…")
        self._calib_ready = False

        def ag(src, plan=bp.plan()):
            gains = src.autogain(plan)
            self._calib_gains = gains
            self._calib_ready = True

        self.sweeper.command(ag)

    def _finish_calibration(self):
        self.det.baseline.finalise()
        self.wifi.mark_baseline()
        self.bt.mark_baseline()
        self.state = "CALIBRATED"
        self.btn_cal.setEnabled(True)
        self.btn_arm.setEnabled(True)
        digest = hashlib.sha256(self.det.baseline.ref_max.astype(np.float32).tobytes() + self.det.baseline.ref_mean.astype(np.float32).tobytes()).hexdigest()
        self.log_event("BASELINE_CALIBRATED", {"sweeps": self.det.baseline.n, "baseline_sha256": digest,
                                               "chunk_gains_db": sorted(set(getattr(self, "_calib_gains", {}).values())), "wifi_aps": len(self.wifi.aps),
                                               "bt_devices": len(self.bt.devices), "margin_db": self.det.margin_db})
        self.lbl_status.setText(f"Baseline recorded ({self.det.baseline.n} sweeps, {len(self.wifi.aps)} Wi-Fi APs, {len(self.bt.devices)} Bluetooth devices). Arm when candidates are seated.")

    def arm(self):
        if self.ledger.key is None:
            QMessageBox.warning(self, "Watchdog key required",
                                "Monitoring cannot be armed without this hall's enrolled watchdog key: unsigned observations cannot be used as evidence.")
            return
        self.state = "ARMED"
        self.armed_at = time.time()
        self.btn_arm.setEnabled(False)
        self.btn_disarm.setEnabled(True)
        self.btn_cal.setEnabled(False)
        self.log_event("WATCHDOG_ARMED", {"centre": self.in_centre.text(), "exam": self.in_exam.text(), "margin_db": self.det.margin_db, "persist": self.det.persist})
        self.lbl_status.setText("ARMED - any transmitter above the baseline that persists is raised as an alert.")

    def disarm(self):
        self.state = "CALIBRATED"
        self.btn_arm.setEnabled(True)
        self.btn_disarm.setEnabled(False)
        self.btn_cal.setEnabled(True)
        self.log_event("WATCHDOG_DISARMED", {"alerts": len(self.alerts), "armed_seconds": int(time.time() - (self.armed_at or time.time()))})

    # ------------------------------------------------------------------ alerts
    def raise_alert(self, source: str, severity: str, message: str, detail: dict):
        a = {"t": time.time(), "source": source, "severity": severity, "message": message, "detail": detail,
             "red_team_tx_active": bool(getattr(self.src, "tx_on", False))}
        self.alerts.append(a)
        self.recent_sources.append((a["t"], source))
        colour = {"HIGH": SEAL, "MEDIUM": AMBER, "LOW": STEEL, "CORROBORATED": SEAL}[severity]
        tag = " [red-team test active]" if a["red_team_tx_active"] else ""
        it = QListWidgetItem(f"{time.strftime('%H:%M:%S')}  {severity:<12} {source:<9} {message}{tag}")
        it.setForeground(QColor(colour))
        self.alert_list.insertItem(0, it)
        self.log_event("RF_ALERT" if source == "SDR" else f"{source}_ALERT", {"severity": severity, "message": message, **detail, "red_team_tx_active": a["red_team_tx_active"]})
        # corroboration: independent sensors within 60 s
        srcs = {s for t, s in self.recent_sources if a["t"] - t < 60}
        if severity != "CORROBORATED" and len(srcs) >= 2 and not any(x["severity"] == "CORROBORATED" and a["t"] - x["t"] < 60 for x in self.alerts):
            self.raise_alert("FUSION", "CORROBORATED", f"Independent sensors agree within 60 s: {', '.join(sorted(srcs))}", {"sources": sorted(srcs)})
        self.flash(f"{severity}: {message}")

    def flash(self, text):
        self.banner.setText(text.upper())
        self.banner.setVisible(True)
        QTimer.singleShot(6000, lambda: self.banner.setVisible(False) if not getattr(self.src, "tx_on", False) else None)

    # ------------------------------------------------------------------ sweep handling
    def on_sweep(self, s: Sweep):
        self.last = s
        self.history.append(s.max_db)
        if self.state == "CALIBRATING" and getattr(self, "_calib_ready", True):
            self.det.baseline.add(s)
            n = self.det.baseline.n
            self.lbl_status.setText(f"Calibrating… {n}/{self.calib_target} sweeps")
            if n >= self.calib_target and time.time() - self.calib_started >= 20:
                self._finish_calibration()
        new, segs = ([], [])
        if self.det.baseline.ready:
            new, segs = self.det.update(s)
        if self.state == "ARMED":
            for e in new:
                sev = "HIGH" if e.band in ("ism433", "ism24") else "MEDIUM"
                self.raise_alert("SDR", sev, f"{e.kind} at {(e.peak_f or e.centre) / 1e6:.2f} MHz (+{e.peak_delta:.0f} dB over baseline, ~{max(e.bw, bp.BIN_HZ) / 1e6:.2f} MHz wide)",
                                 {"freq_mhz": round((e.peak_f or e.centre) / 1e6, 3), "span_mhz": [round(e.f_lo / 1e6, 2), round(e.f_hi / 1e6, 2)], "bw_mhz": round(e.bw / 1e6, 3), "delta_db": round(e.peak_delta, 1), "band": e.band, "class": e.kind})
        self.draw(s, segs)

    def draw(self, s: Sweep, segs):
        self.c_max.setData(self.x, s.max_db)
        self.c_mean.setData(self.x, s.mean_db)
        b = self.det.baseline
        if b.ready:
            self.c_base.setData(self.x, b.ref_max)
            self.c_thr.setData(self.x, self.det.threshold())
            hot = np.where(self.det.hot_mask(s))[0]
            self.hot_scatter.setData(hot, s.max_db[hot])
            ref = b.ref_max
        else:
            self.c_base.setData([], [])
            self.c_thr.setData([], [])
            self.hot_scatter.setData([], [])
            ref = np.median(np.stack(self.history), axis=0) if len(self.history) > 2 else s.max_db
        H = np.stack(list(self.history)[-120:])
        img = np.clip((H - ref) / 30.0, 0, 1) if b.ready else np.clip((H - H.min()) / max(1e-6, np.ptp(H)), 0, 1)
        self.wf_img.setImage(img.T, autoLevels=False, levels=(0, 1))
        self.chip_sweep.setText(f"sweep {s.sweep_s:.2f}s · {bp.total_bins()} bins")
        # band tiles
        active = {}
        for g in segs:
            active[g["band"]] = max(active.get(g["band"], 0), g["delta"])
        for k, (w, lab) in self.band_tiles.items():
            if not b.ready:
                lab.setText("awaiting calibration")
                w.setStyleSheet(f"background:{INK0}; border:1px solid {RULE}; border-radius:2px;")
            elif k in active and not Detector.band_alerting(k):
                lab.setText(f"observing  +{active[k]:.0f} dB (no alerts)")
                lab.setStyleSheet(f"border:0; color:{STEEL}; font-family:'IBM Plex Mono'; font-size:11px;")
                w.setStyleSheet(f"background:{INK0}; border:1px solid {RULE}; border-radius:2px;")
            elif k in active:
                lab.setText(f"ACTIVITY  +{active[k]:.0f} dB")
                lab.setStyleSheet(f"border:0; color:{SEAL}; font-family:'IBM Plex Mono'; font-size:11px;")
                w.setStyleSheet(f"background:#2a1512; border:1px solid {SEAL}; border-radius:2px;")
            else:
                lab.setText("clear")
                lab.setStyleSheet(f"border:0; color:{VERIFY}; font-family:'IBM Plex Mono'; font-size:11px;")
                w.setStyleSheet(f"background:{INK0}; border:1px solid {RULE}; border-radius:2px;")
        for ch, v in self.det.ble_activity(s).items():
            bar = self.ble_bars[ch]
            bar.setValue(int(v["duty"] * 100))
            bar.setStyleSheet(f"QProgressBar::chunk {{ background: {SEAL if v.get('elevated') else STEEL}; }}")
        # emitters table
        ems = sorted(self.det.emitters.values(), key=lambda e: (not Detector.band_alerting(e.band), not e.alerted, -e.last_seen))[:40]
        t = self.tbl_em
        t.setRowCount(len(ems))
        for r, e in enumerate(ems):
            col = SEAL if e.alerted else (AMBER if Detector.band_alerting(e.band) else MUTED)
            t.setItem(r, 0, item(e.id, MUTED, mono=True))
            t.setItem(r, 1, item(f"{(e.peak_f or e.centre) / 1e6:.3f} MHz", col, mono=True))
            t.setItem(r, 2, item(f"{max(e.bw, bp.BIN_HZ) / 1e6:.2f} MHz", mono=True))
            t.setItem(r, 3, item(f"+{e.peak_delta:.1f} dB", col, mono=True))
            t.setItem(r, 4, item(e.kind + ("" if Detector.band_alerting(e.band) else "  · observe only"), None if Detector.band_alerting(e.band) else MUTED))
            t.setItem(r, 5, item(f"{e.duty * 100:.0f}%", mono=True))
            t.setItem(r, 6, item(time.strftime("%H:%M:%S", time.localtime(e.first_seen)), MUTED, mono=True))
        if s.clipped:
            self.lbl_status.setText(f"⚠ {s.clipped} captures clipped - reduce RF gain")

    def on_error(self, msg):
        self.lbl_status.setText(f"Radio error: {msg}")

    # ------------------------------------------------------------------ scanners
    def refresh_wifi(self):
        aps = sorted(self.wifi.aps.values(), key=lambda a: -a.signal)
        t = self.tbl_wifi
        t.setRowCount(len(aps))
        now = time.time()
        for r, a in enumerate(aps):
            stale = now - a.last_seen > 40
            status = "BASELINE" if a.in_baseline else "NEW"
            col = MUTED if stale else (PAPER2 if a.in_baseline else SEAL)
            t.setItem(r, 0, item(a.ssid or "(hidden)", col))
            t.setItem(r, 1, item(a.bssid, MUTED, mono=True))
            t.setItem(r, 2, item(a.chan, mono=True))
            t.setItem(r, 3, item(f"{a.signal}%", col, mono=True, align_right=True))
            t.setItem(r, 4, item("GONE" if stale else status, col, mono=True))
            t.setItem(r, 5, item({0: "", 1: "possible", 2: "likely", 3: "likely", 4: "likely"}[min(4, a.hotspot_score)], AMBER if a.hotspot_score >= 2 else MUTED))
            if self.state == "ARMED" and not a.in_baseline and not stale and a.signal >= 35 and a.bssid not in self.wifi_alerted:
                self.wifi_alerted.add(a.bssid)
                sev = "HIGH" if a.hotspot_score >= 2 else "MEDIUM"
                self.raise_alert("WIFI", sev, f"New Wi-Fi network '{a.ssid or 'hidden'}' ({a.bssid}, ch {a.chan}, {a.signal}%)" + (" - looks like a phone hotspot" if a.hotspot_score >= 2 else ""),
                                 {"ssid": a.ssid, "bssid": a.bssid, "channel": a.chan, "signal": a.signal, "hotspot_score": a.hotspot_score})
        if self.wifi.error:
            self.lbl_status.setText(f"Wi-Fi scanner: {self.wifi.error}")

    def refresh_bt(self):
        devs = sorted(self.bt.devices.values(), key=lambda d: -(d.rssi if d.rssi is not None else -200))
        t = self.tbl_bt
        t.setRowCount(len(devs))
        now = time.time()
        for r, d in enumerate(devs):
            stale = now - d.last_seen > 60
            named = bool(d.name) and d.name.replace("-", ":").upper() != d.addr
            col = MUTED if stale else (PAPER2 if d.in_baseline else SEAL)
            t.setItem(r, 0, item(d.name if named else "(anonymous / rotating address)", col))
            t.setItem(r, 1, item(d.addr, MUTED, mono=True))
            t.setItem(r, 2, item("" if d.rssi is None else f"{d.rssi} dBm", col, mono=True, align_right=True))
            t.setItem(r, 3, item("GONE" if stale else ("BASELINE" if d.in_baseline else "NEW"), col, mono=True))
            # anonymous BLE addresses rotate every ~15 min: only alert on named devices or very close ones
            close = d.rssi is not None and d.rssi >= -65
            if self.state == "ARMED" and not d.in_baseline and not stale and d.addr not in self.bt_alerted and (named and (d.rssi or -100) >= -85 or close):
                self.bt_alerted.add(d.addr)
                sev = "HIGH" if close else "MEDIUM"
                self.raise_alert("BLUETOOTH", sev, f"New Bluetooth device '{d.name if named else 'anonymous'}' ({d.addr}, RSSI {d.rssi} dBm)",
                                 {"name": d.name if named else "", "address": d.addr, "rssi": d.rssi})

    # ------------------------------------------------------------------ red team
    def toggle_tx(self, on: bool):
        g = float(self.sl_tx.value())
        self.sweeper.command(lambda s: s.set_test_tx(on, g))
        self.btn_tx.setText("Stop test transmitter" if on else "Start test transmitter")
        self.log_event("RED_TEAM_TX", {"on": on, "freq_mhz": TEST_TX_FREQ / 1e6, "tx_gain_db": g, "source": self.src.kind})
        if on:
            self.banner.setText(f"RED-TEAM TEST TRANSMITTER ACTIVE · {TEST_TX_FREQ / 1e6:.2f} MHz · gain {g:.0f} dB")
            self.banner.setVisible(True)
        else:
            self.banner.setVisible(False)

    def _inject(self, k, on):
        self.src.injected[k] = on
        self.log_event("RED_TEAM_SIM", {"signal": k, "on": on})

    # ------------------------------------------------------------------ ledger / key / sync / export
    def log_event(self, etype, payload):
        payload = {"centre": self.in_centre.text() if hasattr(self, "in_centre") else self.centre_code, **payload}
        self.ledger.append(etype, payload)
        if hasattr(self, "tbl_ledger"):
            self.refresh_ledger()

    def refresh_ledger(self):
        evs = self.ledger.events[-200:][::-1]
        t = self.tbl_ledger
        t.setRowCount(len(evs))
        for r, e in enumerate(evs):
            t.setItem(r, 0, item(e["seq"], MUTED, mono=True))
            t.setItem(r, 1, item(e["type"], SEAL if "ALERT" in e["type"] else (AMBER if "RED_TEAM" in e["type"] else PAPER), mono=True))
            t.setItem(r, 2, item(time.strftime("%H:%M:%S", time.localtime(e["device_time"])), MUTED, mono=True))
            t.setItem(r, 3, item(e["hash"][:16] + "…", MUTED, mono=True))
            t.setItem(r, 4, item("Ed25519 ✓" if e["signature"] else "unsigned", VERIFY if e["signature"] else MUTED, mono=True))

    def _autodetect_key(self):
        user = os.environ.get("USER", "")
        for p in sorted(glob.glob(f"/media/{user}/*/ghostpaper/*.json") + glob.glob(f"/run/media/{user}/*/ghostpaper/*.json")):
            try:
                kf = json.loads(Path(p).read_text())
                if kf.get("kind") == "watchdog":
                    self._use_key(kf, f"pendrive {p}")
                    return
            except Exception:
                continue

    def pick_key(self):
        p, _ = QFileDialog.getOpenFileName(self, "Watchdog key", str(ROOT.parent / "backend" / "data" / "demo_keys" / "watchdog"), "Key files (*.json)")
        if p:
            try:
                self._use_key(json.loads(Path(p).read_text()), p)
            except Exception as e:
                QMessageBox.warning(self, "Key", f"Could not load key: {e}")

    def _use_key(self, kf, where):
        self.ledger.load_key(kf)
        code = kf.get("id", "")
        if code and not self.in_centre.text():
            self.in_centre.setText(code)
        if code and not self.in_user.text():
            self.in_user.setText(f"centre-{code.lower()}")
        set_chip(self.chip_key, f"KEY {code} · SIGNING", VERIFY)
        self.lbl_key.setText(f"Signing new events with {code}'s dedicated watchdog key (loaded from {where}).")
        self.log_event("DEVICE_KEY_LOADED", {"ed25519_pk": kf["ed25519_pk"], "from": "pendrive" if "pendrive" in where else "file"})

    def verify_ledger(self):
        ok, msg = self.ledger.verify()
        (QMessageBox.information if ok else QMessageBox.critical)(self, "Ledger", msg)

    def sync(self):
        import httpx

        evs = [e for e in self.ledger.pending() if e["signature"]]
        if not evs:
            QMessageBox.information(self, "Sync", "Nothing to sync (only signed events are uploaded; load the watchdog key first).")
            return
        try:
            with httpx.Client(base_url=self.in_api.text(), timeout=15) as c:
                r = c.post("/api/auth/login", json={"username": self.in_user.text(), "password": self.in_pw.text()})
                r.raise_for_status()
                csrf = r.json()["csrf"]
                r = c.post("/api/centre/watchdog/sync", json={"device_pk": self.ledger.keyfile["ed25519_pk"], "events": evs}, headers={"X-CSRF-Token": csrf})
                r.raise_for_status()
                res = r.json()
            self.ledger.mark_synced(res["head_seq"])
            alerts = res.get("alerts", [])
            QMessageBox.information(self, "Sync", f"Accepted {res['accepted']}, duplicates {res['duplicates']}, rejected {len(res['rejected'])}"
                                    + (f", ALERTS {len(alerts)} (ledger conflicts preserved on the server)" if alerts else "") + ".")
        except Exception as e:
            QMessageBox.warning(self, "Sync failed", str(e))

    def export(self):
        out = DATA / "exports" / time.strftime("%Y%m%d-%H%M%S")
        out.mkdir(parents=True, exist_ok=True)
        pyqtgraph.exporters.ImageExporter(self.plot.plotItem).export(str(out / "spectrum.png"))
        pyqtgraph.exporters.ImageExporter(self.wf.plotItem).export(str(out / "waterfall.png"))
        report = {
            "format": "ghostpaper/watchdog-evidence/v1", "centre": self.in_centre.text(), "exam": self.in_exam.text(),
            "generated_at": int(time.time()), "radio": self.src.label(), "source": self.src.kind, "state": self.state,
            "baseline_sweeps": self.det.baseline.n, "margin_db": self.det.margin_db,
            "alerts": self.alerts, "emitters": [{"id": e.id, "centre_mhz": e.centre / 1e6, "bw_mhz": e.bw / 1e6, "class": e.kind, "delta_db": e.peak_delta,
                                                  "first_seen": e.first_seen, "last_seen": e.last_seen, "alerted": e.alerted} for e in self.det.emitters.values()],
            # bystander identifiers are exported only as keyed pseudonyms (P2-8)
            "wifi": [self.ledger.sanitize({"ssid": a.ssid, "bssid": a.bssid, "chan": a.chan, "signal": a.signal, "baseline": a.in_baseline}) for a in self.wifi.aps.values()],
            "bluetooth": [self.ledger.sanitize({"name": d.name, "address": d.addr, "rssi": d.rssi, "baseline": d.in_baseline}) for d in self.bt.devices.values()],
            "ledger_head": self.ledger.events[-1]["hash"] if self.ledger.events else None,
            "limitations": ["RF energy indicates a transmitter, not a specific person or device.",
                            "Classification is heuristic (band, bandwidth, hopping).",
                            "Bluetooth LE devices rotate addresses; anonymous devices may be counted more than once.",
                            "Signal strength gives approximate proximity only."],
        }
        (out / "report.json").write_text(json.dumps(report, indent=1, default=str))
        manifest = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(out.iterdir())}
        body = json.dumps(manifest, sort_keys=True).encode()
        sig = b64e(self.ledger.key.sign(b"GP-WATCHDOG-EXPORT-v1" + hashlib.sha256(body).digest())) if self.ledger.key else None
        (out / "manifest.json").write_text(json.dumps({"files": manifest, "signature": sig, "signer": self.ledger.keyfile["id"] if self.ledger.keyfile else None}, indent=1))
        self.log_event("EVIDENCE_EXPORTED", {"path": str(out), "manifest_sha256": hashlib.sha256(body).hexdigest(), "signed": bool(sig)})
        QMessageBox.information(self, "Evidence exported", f"Saved to {out}\n{len(manifest)} files hashed{' and signed' if sig else ''}.")

    # ------------------------------------------------------------------ misc
    def tick(self):
        self.chip_clock.setText(time.strftime("%H:%M:%S"))
        colour = {"IDLE": PAPER2, "CALIBRATING": AMBER, "CALIBRATED": STEEL, "ARMED": VERIFY}[self.state]
        recent_alert = any(time.time() - a["t"] < 20 for a in self.alerts)
        set_chip(self.chip_state, "ALERT" if self.state == "ARMED" and recent_alert else self.state, SEAL if recent_alert and self.state == "ARMED" else colour)
        temp = self.src.temperature() if self.src.kind == "SDR" and int(time.time()) % 5 == 0 else None
        if temp is not None:
            self.chip_temp.setText(f"LMS7 {temp:.1f}°C")
        if self.src.kind == "SIM":
            self.chip_temp.setText("SIMULATED")

    def closeEvent(self, ev):
        self.log_event("WATCHDOG_STOPPED", {"alerts": len(self.alerts)})
        self.sweeper.stop()
        self.wifi.stop()
        self.bt.stop()
        self.sweeper.join(3)
        self.src.close()
        ev.accept()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Ghost Paper hall watchdog")
    ap.add_argument("--simulate", action="store_true", help="use the simulated radio instead of the SDR")
    ap.add_argument("--centre", default="")
    ap.add_argument("--exam", default="")
    a = ap.parse_args(argv)
    app = QApplication(sys.argv[:1])
    app.setApplicationName("Ghost Paper Watchdog")
    app.setDesktopFileName("ghostpaper-watchdog")
    icon = ROOT / "assets" / "watchdog.svg"
    if icon.exists():
        app.setWindowIcon(QIcon(str(icon)))
    load_fonts()
    app.setStyleSheet(QSS)
    w = Watchdog(simulate=a.simulate, centre=a.centre, exam=a.exam)
    w.show()
    sys.exit(app.exec())
