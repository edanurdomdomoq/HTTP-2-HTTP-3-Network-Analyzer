import sys
import random
import time
import subprocess
import threading
import os
import pydivert  # WinDivert
import matplotlib
matplotlib.use('Qt5Agg')

from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QGroupBox, QCheckBox, QLabel, QLineEdit, 
                             QComboBox, QPushButton, QFrame, QSizePolicy, QMessageBox, 
                             QTextEdit, QGridLayout, QSlider, QDialog, QListWidget, QSplitter)
from PyQt5.QtCore import Qt, QTimer, QThread, pyqtSignal
from PyQt5.QtGui import QFont, QPixmap
from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg
from matplotlib.figure import Figure

# ==========================================
# 0. YARDIM PENCERESİ
# ==========================================
class HelpDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Ağ Parametreleri Bilgi Merkezi")
        self.setGeometry(300, 300, 1000, 600)
        self.setStyleSheet("background-color: #252525; color: white;")
        self.data = {
            "GECİKME (LAG)": ("Paketin hedefe ulaşma süresini uzatır.", "info_lag.png"),
            "JITTER": ("Gecikme süresindeki kararsızlıktır.", "info_jitter.png"),
            "PAKET KAYBI (DROP)": ("Paketlerin yolda kaybolmasıdır.", "info_drop.png"),
            "DUPLICATE": ("Paketlerin çift gitmesidir.", "info_dup.png"),
            "THROTTLE": ("Bant genişliği kısıtlamasıdır.", "info_thr.png"),
            "TAMPER": ("Paket içeriğinin bozulmasıdır.", "info_tamper.png"),
            "HTTP/2 (TCP)": ("Eski standart. HoL Blocking sorunu yaşar.", "info_http2.png"),
            "HTTP/3 (UDP)": ("Yeni standart. Kayıplara karşı dirençlidir.", "info_http3.png")
        }
        self.init_ui()
    def init_ui(self):
        layout = QHBoxLayout(self)
        self.list = QListWidget()
        self.list.addItems(self.data.keys())
        self.list.setStyleSheet("QListWidget { background-color: #1e1e1e; font-size: 16px; } QListWidget::item { padding: 15px; } QListWidget::item:selected { background-color: #3498db; }")
        self.list.currentRowChanged.connect(self.update)
        right = QFrame(); r_lay = QVBoxLayout(right)
        self.lbl_t = QLabel(); self.lbl_t.setStyleSheet("font-size: 24px; font-weight: bold; color: #3498db;")
        self.lbl_img = QLabel(); self.lbl_img.setAlignment(Qt.AlignCenter); self.lbl_img.setStyleSheet("background: #1a1a1a; border: 2px dashed #444; min-height: 250px;")
        self.txt = QTextEdit(); self.txt.setReadOnly(True); self.txt.setStyleSheet("background: transparent; border: none; font-size: 18px;")
        r_lay.addWidget(self.lbl_t); r_lay.addWidget(self.lbl_img); r_lay.addWidget(self.txt)
        split = QSplitter(Qt.Horizontal); split.addWidget(self.list); split.addWidget(right); split.setSizes([300, 700])
        layout.addWidget(split); self.list.setCurrentRow(0)
    def update(self, idx):
        k = self.list.item(idx).text(); d, f = self.data[k]
        self.lbl_t.setText(k); self.txt.setText(d)
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), f)
        if os.path.exists(path): self.lbl_img.setPixmap(QPixmap(path).scaled(500, 250, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        else: self.lbl_img.setText("[ GÖRSEL YOK ]")

# ==========================================
# 1. TRAFİK MOTORU (SEÇİCİ FİLTRELEME - 20000 PORTU)
# ==========================================
class TrafficShaper(QThread):
    error_signal = pyqtSignal(str)
    def __init__(self):
        super().__init__()
        self.running = False
        # ÖNEMLİ: Sadece Yerel Portu 20000-20010 olan trafiği boz!
        # Böylece Arka Plandaki (Background) ölçüm etkilenmez.
        base_filter = "(tcp.DstPort == 443 or udp.DstPort == 443 or tcp.SrcPort == 443 or udp.SrcPort == 443)"
        port_filter = "(tcp.SrcPort >= 20000 and tcp.SrcPort <= 20010 or udp.SrcPort >= 20000 and udp.SrcPort <= 20010 or tcp.DstPort >= 20000 and tcp.DstPort <= 20010 or udp.DstPort >= 20000 and udp.DstPort <= 20010)"
        self.filter = f"{base_filter} and {port_filter}"
        
        self.params = {"lag": 0, "jitter": 0, "drop": 0, "duplicate": 0, "throttle": 0, "tamper": 0}
        self.flags = {"lag": False, "jitter": False, "drop": False, "duplicate": False, "throttle": False, "tamper": False}

    def update_params(self, flags, values): self.flags = flags; self.params = values

    def run(self):
        self.running = True
        try:
            with pydivert.WinDivert(self.filter) as w:
                for packet in w:
                    if not self.running: break
                    
                    # Drop
                    if self.flags["drop"] and random.uniform(0, 100) < self.params["drop"]: continue 
                    
                    # Duplicate
                    if self.flags["duplicate"] and random.uniform(0, 100) < self.params["duplicate"]: 
                        w.send(packet, recalculate_checksum=True)

                    # Lag
                    if self.flags["lag"]:
                        delay = self.params["lag"]
                        if self.flags["jitter"]: delay += random.uniform(-self.params["jitter"], self.params["jitter"])
                        if delay > 0: time.sleep(max(0, delay) / 1000.0)

                    w.send(packet, recalculate_checksum=True)
        except Exception as e: self.error_signal.emit(f"WinDivert: {e}")

    def stop(self): self.running = False

# ==========================================
# 2. VERİ MOTORU (ÇİFT ÇEKİRDEK - DUAL PROBE)
# ==========================================
class DualDataProbe(QThread):
    data_signal = pyqtSignal(dict)
    
    def __init__(self):
        super().__init__()
        self.running = False
        self.target_url = ""
        self.mode = "Auto"
        self.file_size_bytes = 0
        self.proc_fg = None # Foreground (Etkilenen)
        self.proc_bg = None # Background (Temiz)

    def set_target(self, url, mode, size_val, size_unit):
        self.mode = mode
        if "HIZ TESTİ" in url or url == "":
            m = 1
            if size_unit == "KB": m = 1024
            elif size_unit == "MB": m = 1024**2
            elif size_unit == "GB": m = 1024**3
            self.file_size_bytes = int(float(size_val) * m)
            self.target_url = f"https://speed.cloudflare.com/__down?bytes={self.file_size_bytes}"
        else: self.target_url = url; self.file_size_bytes = 0

    def run(self):
        self.running = True
        fmt = "dns:%{time_namelookup}|ssl:%{time_appconnect}|ttfb:%{time_starttransfer}|total:%{time_total}|speed:%{speed_download}"
        
        while self.running:
            try:
                # --- 1. FOREGROUND PROBE (SİMÜLASYONLU - Port 20000) ---
                cmd_fg = ["curl", "-w", fmt, "-o", "NUL", "-s", "--connect-timeout", "2", "--local-port", "20000-20010"]
                if "TCP" in self.mode: cmd_fg.append("--http2")
                elif "UDP" in self.mode: cmd_fg.append("--http3")
                cmd_fg.append(self.target_url)

                # --- 2. BACKGROUND PROBE (TEMİZ - Rastgele Port) ---
                # Bu, WinDivert filtresine takılmaz, gerçek hızı ölçer
                cmd_bg = ["curl", "-w", fmt, "-o", "NUL", "-s", "--connect-timeout", "2"]
                # Arka plan ölçümünü de aynı protokolde yapalım ki adil olsun
                if "TCP" in self.mode: cmd_bg.append("--http2")
                elif "UDP" in self.mode: cmd_bg.append("--http3")
                cmd_bg.append(self.target_url)

                # İkisini de başlat
                self.proc_fg = subprocess.Popen(cmd_fg, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, creationflags=subprocess.CREATE_NO_WINDOW if sys.platform=='win32' else 0)
                self.proc_bg = subprocess.Popen(cmd_bg, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, creationflags=subprocess.CREATE_NO_WINDOW if sys.platform=='win32' else 0)

                # Bekle
                while self.proc_fg.poll() is None or self.proc_bg.poll() is None:
                    if not self.running:
                        self.terminate_procs(); return
                    time.sleep(0.1)

                # Sonuçları Al
                out_fg, _ = self.proc_fg.communicate()
                out_bg, _ = self.proc_bg.communicate()
                
                res_fg = self.parse_curl(out_fg)
                res_bg = self.parse_curl(out_bg)
                
                # Verileri Paketle
                final_data = {
                    "fg": res_fg, # Simüle edilen (Kayıplı)
                    "bg": res_bg, # Saf (Kayıpsız)
                    "target_bytes": self.file_size_bytes
                }
                self.data_signal.emit(final_data)

            except Exception as e: pass
            if not self.running: break
            
            # CPU ve Ağ Yükü Dengesi için bekleme
            # İki kol birden yüklendiği için biraz daha uzun ara verelim
            time.sleep(1.0)

    def parse_curl(self, output):
        data = {"speed_mb": 0, "ttfb": 0, "ssl": 0, "total": 0}
        if "dns:" in output:
            try:
                parts = output.split("|")
                for p in parts:
                    if ":" in p:
                        k, v = p.split(":")
                        data[k] = float(v.replace(",", "."))
                data["speed_mb"] = data.get("speed", 0) / 1024 / 1024
            except: pass
        return data

    def terminate_procs(self):
        try: self.proc_fg.terminate()
        except: pass
        try: self.proc_bg.terminate()
        except: pass

    def stop(self): 
        self.running = False; self.terminate_procs(); self.wait()

# ==========================================
# 3. ARAYÜZ (AYNI)
# ==========================================
class StatCard(QFrame):
    def __init__(self, title, unit, color):
        super().__init__(); self.setFrameShape(QFrame.StyledPanel)
        self.setStyleSheet(f"background-color: #252525; border-left: 8px solid {color}; border-radius: 8px;")
        self.unit = unit; lay = QVBoxLayout(); lay.setSpacing(5)
        self.lbl_title = QLabel(title); self.lbl_title.setStyleSheet(f"color: {color}; font-size: 14px; font-weight: bold; letter-spacing: 1px;")
        self.lbl_val = QLabel("-"); self.lbl_val.setStyleSheet("color: #ecf0f1; font-size: 48px; font-weight: 900;")
        self.lbl_avg = QLabel("Ort: -"); self.lbl_avg.setStyleSheet("color: #999; font-size: 13px;")
        lay.addWidget(self.lbl_title); lay.addWidget(self.lbl_val); lay.addWidget(self.lbl_avg); self.setLayout(lay)
    def update_val(self, val, avg): self.lbl_val.setText(f"{val:.2f}"); self.lbl_avg.setText(f"Ort: {avg:.2f} {self.unit}")
    def reset(self): self.lbl_val.setText("-"); self.lbl_avg.setText("Ort: -")

class ControlCard(QFrame):
    def __init__(self, title, unit, max_val, color):
        super().__init__(); self.setStyleSheet(f"QFrame {{ background-color: #2c2c2c; border: 1px solid #3e3e3e; border-radius: 8px; }} QLabel {{ color: #ccc; border: none; font-size: 14px; }}")
        lay = QVBoxLayout(); lay.setSpacing(10); lay.setContentsMargins(12,12,12,12)
        h_lay = QHBoxLayout()
        self.chk = QCheckBox(title); self.chk.setStyleSheet(f"QCheckBox {{ font-weight: bold; color: {color}; border: none; font-size: 16px; }} QCheckBox::indicator {{ width: 24px; height: 24px; }}")
        self.val_input = QLineEdit("0"); self.val_input.setFixedWidth(70); self.val_input.setStyleSheet("background-color: #1a1a1a; color: white; border: none; border-radius: 4px; padding: 6px; font-size: 16px; font-weight: bold;")
        h_lay.addWidget(self.chk); h_lay.addStretch(); h_lay.addWidget(self.val_input); h_lay.addWidget(QLabel(unit))
        self.slider = QSlider(Qt.Horizontal); self.slider.setRange(0, max_val)
        self.slider.setStyleSheet(f"QSlider::groove:horizontal {{ height: 10px; background: #444; border-radius: 5px; }} QSlider::handle:horizontal {{ background: {color}; width: 24px; height: 24px; margin: -7px 0; border-radius: 12px; }}")
        self.slider.valueChanged.connect(lambda v: self.val_input.setText(str(v))); self.val_input.textChanged.connect(lambda t: self.slider.setValue(int(t)) if t.isdigit() else None)
        lay.addLayout(h_lay); lay.addWidget(self.slider); self.setLayout(lay)

class LiveGraph(FigureCanvasQTAgg):
    def __init__(self, title, color):
        self.fig = Figure(figsize=(4, 2), dpi=100); self.fig.patch.set_facecolor('#202020')
        self.ax = self.fig.add_subplot(111); self.ax.set_facecolor('#1a1a1a')
        self.ax.set_title(title, color='#bdc3c7', fontsize=14, pad=15); self.ax.tick_params(colors='#999', labelsize=11) 
        self.ax.spines['top'].set_visible(False); self.ax.spines['right'].set_visible(False)
        self.ax.spines['bottom'].set_color('#333'); self.ax.spines['left'].set_color('#333')
        self.ax.grid(True, color='#2a2a2a'); self.line_color = color
        self.data = [0] * 50; self.line, = self.ax.plot(self.data, color=color, linewidth=2.5)
        self.ax.fill_between(range(50), self.data, color=color, alpha=0.15)
        super().__init__(self.fig); self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
    def update_data(self, val): self.data.pop(0); self.data.append(val); self.line.set_ydata(self.data); self.ax.set_ylim(0, max(max(self.data)*1.1, 1)); self.draw()
    def reset(self): self.data = [0] * 50; self.line.set_ydata(self.data); self.ax.set_ylim(0, 1); self.draw()

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Network Tester Pro v20 (DUAL-CHANNEL)")
        self.setGeometry(50, 50, 1600, 1000)
        self.setStyleSheet("background-color: #1e1e1e; color: white;")
        self.shaper = TrafficShaper(); self.probe = DualDataProbe(); self.probe.data_signal.connect(self.on_new_data)
        self.history = {"ttfb": [], "speed_mb": [], "ssl": []}
        self.help_dialog = HelpDialog()
        self.init_ui()

    def init_ui(self):
        central = QWidget(); self.setCentralWidget(central); main_lay = QVBoxLayout(central)
        main_lay.setSpacing(25); main_lay.setContentsMargins(25,25,25,25)

        top = QFrame(); top.setStyleSheet("background-color: #2b2b2b; border-radius: 8px;"); top.setFixedHeight(90)
        top_lay = QHBoxLayout(top); top_lay.setSpacing(20)
        input_style = "background-color: #1a1a1a; padding: 12px; border: 2px solid #444; border-radius: 8px; font-size: 16px; font-weight: bold;"
        
        self.combo_url = QComboBox(); self.combo_url.addItems(["⚡ OTO. HIZ TESTİ DOSYASI (Boyut Seçin ->)", "https://www.google.com", "https://cloudflare-quic.com"])
        self.combo_url.setEditable(True); self.combo_url.setStyleSheet(input_style); self.combo_url.setMinimumWidth(350)
        self.combo_mode = QComboBox(); self.combo_mode.addItems(["Auto", "TCP (HTTP/2)", "UDP (HTTP/3)"])
        self.combo_mode.setStyleSheet(input_style); self.combo_mode.setMinimumWidth(180)
        self.txt_size = QLineEdit("10"); self.txt_size.setFixedWidth(80); self.txt_size.setStyleSheet(input_style)
        self.combo_unit = QComboBox(); self.combo_unit.addItems(["MB", "GB", "KB"]); self.combo_unit.setStyleSheet(input_style)

        self.btn_help = QPushButton("❓ NASIL ÇALIŞIR?"); self.btn_help.setCursor(Qt.PointingHandCursor); self.btn_help.setStyleSheet("QPushButton { background-color: #3498db; font-size: 16px; font-weight: bold; padding: 15px 25px; border-radius: 8px; }")
        self.btn_help.clicked.connect(self.show_help)
        self.btn_reset = QPushButton("🟧 TEMİZLE"); self.btn_reset.setCursor(Qt.PointingHandCursor); self.btn_reset.setStyleSheet("QPushButton { background-color: #e67e22; font-size: 16px; font-weight: bold; padding: 15px 25px; border-radius: 8px; }")
        self.btn_reset.clicked.connect(self.reset_all)
        self.btn_start = QPushButton("🟩 BAŞLAT"); self.btn_start.setCheckable(True); self.btn_start.setCursor(Qt.PointingHandCursor); self.btn_start.setStyleSheet("QPushButton { background-color: #27ae60; font-size: 18px; font-weight: bold; padding: 15px 50px; border-radius: 8px; } QPushButton:checked { background-color: #c0392b; }")
        self.btn_start.clicked.connect(self.toggle_test)

        lbl_style = "font-size: 16px; font-weight: bold; color: #ccc;"
        top_lay.addWidget(QLabel("HEDEF:", styleSheet=lbl_style)); top_lay.addWidget(self.combo_url)
        top_lay.addWidget(QLabel("PROT:", styleSheet=lbl_style)); top_lay.addWidget(self.combo_mode)
        sep = QFrame(); sep.setFrameShape(QFrame.VLine); sep.setStyleSheet("color: #444;"); top_lay.addWidget(sep)
        top_lay.addWidget(QLabel("BOYUT:", styleSheet=lbl_style)); top_lay.addWidget(self.txt_size); top_lay.addWidget(self.combo_unit)
        top_lay.addStretch(); top_lay.addWidget(self.btn_help); top_lay.addWidget(self.btn_reset); top_lay.addWidget(self.btn_start)

        mid_lay = QHBoxLayout()
        self.grp_sim = QGroupBox("KONTROL ODASI (SİMÜLASYON)"); self.grp_sim.setStyleSheet("QGroupBox { background-color: #252525; border: 2px solid #333; font-weight: bold; margin-top: 30px; font-size: 16px; } QGroupBox::title { top: -14px; left: 15px; color: #aaa; }")
        sim_grid = QGridLayout(); sim_grid.setSpacing(20)
        self.ctrl_lag = ControlCard("GECİKME (LAG)", "ms", 1000, "#3498db"); sim_grid.addWidget(self.ctrl_lag, 0, 0)
        self.ctrl_jitter = ControlCard("JITTER", "ms", 500, "#9b59b6"); sim_grid.addWidget(self.ctrl_jitter, 0, 1)
        self.ctrl_drop = ControlCard("KAYIP (DROP)", "%", 100, "#e74c3c"); sim_grid.addWidget(self.ctrl_drop, 1, 0)
        self.ctrl_dup = ControlCard("DUPLICATE", "%", 100, "#e67e22"); sim_grid.addWidget(self.ctrl_dup, 1, 1)
        self.ctrl_thr = ControlCard("THROTTLE", "%", 100, "#f1c40f"); sim_grid.addWidget(self.ctrl_thr, 2, 0)
        self.ctrl_tamper = ControlCard("TAMPER", "%", 100, "#95a5a6"); sim_grid.addWidget(self.ctrl_tamper, 2, 1)
        self.grp_sim.setLayout(sim_grid)

        self.grp_report = QGroupBox("CANLI RAPOR VE ANALİZ"); self.grp_report.setStyleSheet(self.grp_sim.styleSheet())
        r_lay = QVBoxLayout(); self.report_box = QTextEdit(); self.report_box.setReadOnly(True); self.report_box.setStyleSheet("background-color: transparent; border: none; color: #ecf0f1; font-family: Consolas; font-size: 18px; line-height: 1.6;")
        r_lay.addWidget(self.report_box); self.grp_report.setLayout(r_lay)
        mid_lay.addWidget(self.grp_sim, 2); mid_lay.addWidget(self.grp_report, 1)

        bot_frame = QFrame(); bot_frame.setStyleSheet("background-color: #202020; border-radius: 8px;"); bot_lay = QVBoxLayout(bot_frame); bot_lay.setSpacing(20)
        hud_lay = QHBoxLayout(); hud_lay.setSpacing(20)
        self.card_speed = StatCard("HIZ (THROUGHPUT)", "MB/s", "#2ecc71"); self.card_ttfb = StatCard("GECİKME (TTFB)", "s", "#e67e22"); self.card_ssl = StatCard("SSL SÜRESİ", "s", "#9b59b6")
        hud_lay.addWidget(self.card_speed); hud_lay.addWidget(self.card_ttfb); hud_lay.addWidget(self.card_ssl)
        graph_lay = QHBoxLayout(); graph_lay.setSpacing(20)
        self.g_speed = LiveGraph("CANLI HIZ", "#2ecc71"); self.g_ttfb = LiveGraph("CANLI GECİKME", "#e67e22"); self.g_ssl = LiveGraph("CANLI SSL", "#9b59b6")
        graph_lay.addWidget(self.g_speed); graph_lay.addWidget(self.g_ttfb); graph_lay.addWidget(self.g_ssl)
        bot_lay.addLayout(hud_lay); bot_lay.addLayout(graph_lay)

        main_lay.addWidget(top); main_lay.addLayout(mid_lay, 3); main_lay.addWidget(bot_frame, 3)
        self.report_box.setText("\n\n   >>> SİSTEM HAZIR <<<\n\n   Dosya boyutunu seçin ve\n   BAŞLAT butonuna basın.")

    def show_help(self): self.help_dialog.show()
    def reset_all(self):
        self.history = {"ttfb": [], "speed_mb": [], "ssl": []}
        self.g_speed.reset(); self.g_ttfb.reset(); self.g_ssl.reset(); self.card_speed.reset(); self.card_ttfb.reset(); self.card_ssl.reset()
        self.report_box.setText("\n\n   >>> VERİLER TEMİZLENDİ <<<")

    def toggle_test(self):
        if self.btn_start.isChecked():
            try:
                vals = {k: float(w.val_input.text()) for k, w in {"lag":self.ctrl_lag,"jitter":self.ctrl_jitter,"drop":self.ctrl_drop,"duplicate":self.ctrl_dup,"throttle":self.ctrl_thr,"tamper":self.ctrl_tamper}.items()}
                flags = {k: w.chk.isChecked() for k, w in {"lag":self.ctrl_lag,"jitter":self.ctrl_jitter,"drop":self.ctrl_drop,"duplicate":self.ctrl_dup,"throttle":self.ctrl_thr,"tamper":self.ctrl_tamper}.items()}
                size_val = self.txt_size.text()
            except: self.btn_start.setChecked(False); QMessageBox.warning(self, "Hata", "Değer hatası!"); return
            self.btn_start.setText("DURDUR"); self.shaper.update_params(flags, vals); self.shaper.start()
            self.probe.set_target(self.combo_url.currentText(), self.combo_mode.currentText(), size_val, self.combo_unit.currentText())
            self.probe.start()
        else:
            self.btn_start.setText("BAŞLAT"); self.shaper.stop(); self.probe.stop(); self.report_box.append("\n   >>> TEST DURDURULDU <<<")

    def on_new_data(self, data):
        # 1. FOREGROUND (ETKİLENEN) VERİYİ KULLAN
        # Grafikler ve Ana Ekran için
        fg = data["fg"]
        bg = data["bg"]
        
        self.history["ttfb"].append(fg["ttfb"]); self.history["speed_mb"].append(fg["speed_mb"]); self.history["ssl"].append(fg["ssl"])
        self.card_ttfb.update_val(fg["ttfb"], sum(self.history["ttfb"])/len(self.history["ttfb"]))
        self.card_speed.update_val(fg["speed_mb"], sum(self.history["speed_mb"])/len(self.history["speed_mb"]))
        self.card_ssl.update_val(fg["ssl"], sum(self.history["ssl"])/len(self.history["ssl"]))
        self.g_speed.update_data(fg["speed_mb"]); self.g_ttfb.update_data(fg["ttfb"]); self.g_ssl.update_data(fg["ssl"])
        
        # 2. ANALİZ: FG (Etkilenen) vs BG (Temiz) Karşılaştırma
        avg_speed = sum(self.history["speed_mb"])/len(self.history["speed_mb"])
        protocol = self.combo_mode.currentText()
        
        # Zaman Kaybı Hesapla (Gerçek Zamanlı)
        # Clean Total (BG) vs Dirty Total (FG)
        time_loss = 0
        if fg["total"] > 0 and bg["total"] > 0:
            time_loss = fg["total"] - bg["total"]
        
        # Metin Hazırla
        loss_msg = ""
        if time_loss > 0.5: # Yarım saniyeden fazla fark varsa
            loss_msg = f"\n⚠️ ZAMAN KAYBI : +{time_loss:.2f} sn (Simülasyon Etkisi)"
        elif time_loss < 0:
            loss_msg = f"\n✅ NORMAL (Etki Yok)"

        txt = f"""
=== CANLI RAPOR (DUAL CHANNEL) ===
• PROTOKOL   : {protocol}
-----------------------------------
• MEVCUT HIZ : {fg['speed_mb']:.2f} MB/s
• İDEAL HIZ  : {bg['speed_mb']:.2f} MB/s (Arka Plan)
-----------------------------------
• NORMAL SÜRE: {bg['total']:.2f} sn
• AKTİF SÜRE : {fg['total']:.2f} sn
{loss_msg}
-----------------------------------
"""
        self.report_box.setText(txt)

    def closeEvent(self, event): self.shaper.stop(); self.probe.stop(); event.accept()

if __name__ == "__main__":
    import ctypes
    if not ctypes.windll.shell32.IsUserAnAdmin(): print("YÖNETİCİ OLARAK BAŞLATIN!")
    app = QApplication(sys.argv); font = QFont("Segoe UI", 14); app.setFont(font); app.setStyle("Fusion"); win = MainWindow(); win.show(); sys.exit(app.exec_())