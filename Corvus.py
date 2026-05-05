import customtkinter as ctk
import psutil
import threading
import time
import pyodbc
from datetime import datetime
from tkinter import Canvas, ttk

# --- THEME & CONFIG ---
BG_COLOR = "#07090D"
CARD_COLOR = "#0F121A"
ACCENT_BLUE = "#00F2FF"
ACCENT_GREEN = "#00FF41"
ACCENT_YELLOW = "#FFD700"
ACCENT_RED = "#FF1F5B"

# --- SQL CONFIGURATION ---
# Update these with your actual SQL Server details
SQL_SERVER = 'YOUR_SERVER_NAME'
DATABASE = 'CorvusSecurity'

class CurvedGraph(ctk.CTkFrame):
    """Custom curved resource graph with real-time text readings."""
    def __init__(self, master, title, color, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.color = color
        
        ctk.CTkLabel(self, text=title, font=("Segoe UI", 11, "bold"), text_color="gray").pack()
        self.canvas = Canvas(self, width=50, height=160, bg=CARD_COLOR, highlightthickness=0)
        self.canvas.pack(pady=5)
        self.reading_label = ctk.CTkLabel(self, text="0%", font=("Consolas", 14, "bold"), text_color=color)
        self.reading_label.pack()

    def update_value(self, value):
        value = max(0, min(100, value))
        self.canvas.delete("bar")
        w, h, r = 50, 160, 12
        
        # Draw Background Track
        self.draw_rounded_rect(0, 0, w, h, r, "#161B22")
        # Draw Live Resource Fill
        fill_h = (value / 100) * h
        if fill_h > 2:
            self.draw_rounded_rect(0, h - fill_h, w, h, r, self.color)
        
        self.reading_label.configure(text=f"{int(value)}%")

    def draw_rounded_rect(self, x1, y1, x2, y2, radius, color):
        self.canvas.create_rectangle(x1, y1+radius, x2, y2-radius, fill=color, outline=color, tags="bar")
        self.canvas.create_rectangle(x1+radius, y1, x2-radius, y2, fill=color, outline=color, tags="bar")
        self.canvas.create_oval(x1, y1, x1+radius*2, y1+radius*2, fill=color, outline=color, tags="bar")
        self.canvas.create_oval(x1, y2-radius*2, x1+radius*2, y2, fill=color, outline=color, tags="bar")

class CorvusEDR(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("CORVUS PREMIER EDR v2.0")
        self.geometry("1150x850")
        self.configure(fg_color=BG_COLOR)
        
        # System State
        self.protection_enabled = True
        self.exclusions = []
        self.threat_history = []
        self.seen_pids = set()
        
        # UI Structure
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Sidebar
        self.sidebar = ctk.CTkFrame(self, width=220, fg_color=CARD_COLOR, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        ctk.CTkLabel(self.sidebar, text="🐦 CORVUS", font=("Orbitron", 26, "bold"), text_color=ACCENT_BLUE).pack(pady=40)
        
        self.create_nav_btn("📊 Dashboard", self.show_dashboard)
        self.create_nav_btn("📑 Threat Reports", self.show_reports)
        self.create_nav_btn("🔄 Update Signatures", self.show_update_page)
        
        # Navigation Icons (Bottom-Left)
        self.bot_nav = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        self.bot_nav.pack(side="bottom", fill="x", pady=25, padx=15)
        ctk.CTkButton(self.bot_nav, text="⚙️", width=45, fg_color="#1F2937", command=self.show_settings).pack(side="left", padx=5)
        ctk.CTkButton(self.bot_nav, text="👤", width=45, fg_color="#1F2937", command=self.show_support).pack(side="left", padx=5)

        # Main Viewport
        self.main_view = ctk.CTkFrame(self, fg_color=BG_COLOR, corner_radius=20)
        self.main_view.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")

        self.show_dashboard()
        
        # Unified Performance & Security Engine
        threading.Thread(target=self.unified_engine, daemon=True).start()

    def create_nav_btn(self, text, command):
        btn = ctk.CTkButton(self.sidebar, text=text, command=command, fg_color="transparent", 
                            hover_color="#1B222C", anchor="w", font=("Segoe UI", 14))
        btn.pack(pady=8, padx=15, fill="x")

    def clear_view(self):
        for widget in self.main_view.winfo_children():
            widget.destroy()

    # --- PAGE: DASHBOARD ---
    def show_dashboard(self):
        self.clear_view()
        # PPID Real-time Alert Panel
        alert_frame = ctk.CTkFrame(self.main_view, fg_color="#1A0F0F", border_color=ACCENT_RED, border_width=1)
        alert_frame.pack(fill="x", padx=10, pady=10)
        ctk.CTkLabel(alert_frame, text="🚨 REAL-TIME PPID SPOOFING ALERTS", font=("Segoe UI", 12, "bold"), text_color=ACCENT_RED).pack(pady=5, padx=15, anchor="w")
        self.dash_log = ctk.CTkTextbox(alert_frame, height=120, fg_color="#0D0707", font=("Consolas", 11))
        self.dash_log.pack(fill="x", padx=15, pady=(0, 15))
        
        # Resource Graph Grid
        g_frame = ctk.CTkFrame(self.main_view, fg_color=CARD_COLOR, corner_radius=15)
        g_frame.pack(fill="x", padx=10, pady=10)
        g_frame.grid_columnconfigure((0,1,2,3), weight=1)
        
        self.cpu_g = CurvedGraph(g_frame, "CPU LOAD", ACCENT_BLUE); self.cpu_g.grid(row=0, column=0, pady=20)
        self.ram_g = CurvedGraph(g_frame, "RAM USAGE", ACCENT_GREEN); self.ram_g.grid(row=0, column=1, pady=20)
        self.disk_g = CurvedGraph(g_frame, "DISK I/O", ACCENT_YELLOW); self.disk_g.grid(row=0, column=2, pady=20)
        self.net_g = CurvedGraph(g_frame, "NET ACTIVITY", ACCENT_BLUE); self.net_g.grid(row=0, column=3, pady=20)

    # --- PAGE: REPORTS (ELEGANT TABLE) ---
    def show_reports(self):
        self.clear_view()
        ctk.CTkLabel(self.main_view, text="THREAT ANALYSIS REPORT", font=("Orbitron", 20, "bold"), text_color=ACCENT_RED).pack(pady=20)
        
        container = ctk.CTkFrame(self.main_view, fg_color=CARD_COLOR)
        container.pack(fill="both", expand=True, padx=20, pady=10)

        # Styling the table
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Treeview", background=CARD_COLOR, foreground="white", fieldbackground=CARD_COLOR, rowheight=30)
        style.map("Treeview", background=[('selected', ACCENT_BLUE)])

        cols = ("Time", "Process", "PID", "Parent", "Event Type")
        self.tree = ttk.Treeview(container, columns=cols, show="headings")
        for col in cols:
            self.tree.heading(col, text=col.upper())
            self.tree.column(col, anchor="center")

        for threat in self.threat_history:
            self.tree.insert("", "end", values=threat)
        
        self.tree.pack(fill="both", expand=True)

    # --- PAGE: UPDATE (SQL INTEGRATION) ---
    def show_update_page(self):
        self.clear_view()
        ctk.CTkLabel(self.main_view, text="SIGNATURE UPDATE CENTER", font=("Orbitron", 20, "bold")).pack(pady=20)
        
        self.upd_status = ctk.CTkLabel(self.main_view, text="Ready to fetch updates...", text_color="gray")
        self.upd_status.pack(pady=5)
        
        ctk.CTkButton(self.main_view, text="Download Latest Signatures", fg_color=ACCENT_BLUE, text_color="black", 
                     command=self.fetch_sql_signatures).pack(pady=15)
        
        self.sig_box = ctk.CTkTextbox(self.main_view, height=250, fg_color=CARD_COLOR)
        self.sig_box.pack(fill="x", padx=40, pady=10)

    def fetch_sql_signatures(self):
        try:
            conn_str = f'DRIVER={{SQL Server}};SERVER={SQL_SERVER};DATABASE={DATABASE};Trusted_Connection=yes;'
            conn = pyodbc.connect(conn_str)
            cursor = conn.cursor()
            cursor.execute("SELECT SignatureName FROM ThreatLibrary")
            rows = cursor.fetchall()
            sigs = [r[0] for r in rows]
            conn.close()
            
            self.sig_box.delete("0.0", "end")
            self.sig_box.insert("end", "\n".join(sigs))
            self.upd_status.configure(text=f"Sync Complete: {len(sigs)} signatures loaded.", text_color=ACCENT_GREEN)
        except Exception as e:
            self.upd_status.configure(text=f"SQL Sync Failed: {str(e)}", text_color=ACCENT_RED)

    # --- PAGE: SETTINGS & SUPPORT ---
    def show_settings(self):
        self.clear_view()
        ctk.CTkLabel(self.main_view, text="ENGINE SETTINGS", font=("Orbitron", 20, "bold")).pack(pady=20)
        
        # Exclusions
        f = ctk.CTkFrame(self.main_view, fg_color=CARD_COLOR); f.pack(fill="x", padx=40, pady=10)
        self.ex_entry = ctk.CTkEntry(f, placeholder_text="Enter process name to exclude...", width=300)
        self.ex_entry.pack(side="left", padx=20, pady=20)
        ctk.CTkButton(f, text="Add Exclusion", width=100, command=lambda: self.exclusions.append(self.ex_entry.get())).pack(side="left")

        # Pause Logic
        p = ctk.CTkFrame(self.main_view, fg_color=CARD_COLOR); p.pack(fill="x", padx=40, pady=10)
        ctk.CTkLabel(p, text="Pause Engine Protection:").pack(pady=10)
        ctk.CTkSegmentedButton(p, values=["Active", "30 Min", "1 Hour"], 
                               command=lambda v: setattr(self, 'protection_enabled', v=="Active")).pack(pady=10)

    def show_support(self):
        self.clear_view()
        box = ctk.CTkFrame(self.main_view, fg_color=CARD_COLOR, corner_radius=20, border_width=1, border_color=ACCENT_BLUE)
        box.place(relx=0.5, rely=0.5, anchor="center")
        ctk.CTkLabel(box, text="CORVUS AUTHOR SUPPORT", font=("Orbitron", 18, "bold"), text_color=ACCENT_BLUE).pack(pady=20, padx=50)
        ctk.CTkLabel(box, text="Name: Akash K.\nEmail: dev@corvus-security.io", font=("Segoe UI", 14)).pack(pady=20)

    # --- THE UNIFIED ENGINE (REAL-TIME) ---
    def unified_engine(self):
        while True:
            if self.protection_enabled:
                try:
                    # 1. Hardware Polling (Fixed Real-Time Delta)
                    cpu = psutil.cpu_percent(interval=0.1)
                    ram = psutil.virtual_memory().percent
                    disk = psutil.disk_usage('/').percent
                    
                    self.after(0, lambda: self.cpu_g.update_value(cpu))
                    self.after(0, lambda: self.ram_g.update_value(ram))
                    self.after(0, lambda: self.disk_g.update_value(disk))
                    
                    # 2. PPID Spoofing Detection Logic
                    for proc in psutil.process_iter(['pid', 'name', 'ppid']):
                        pid = proc.info['pid']
                        if pid in self.seen_pids or pid <= 4: continue
                        
                        name = proc.info['name'].lower()
                        if any(ex in name for ex in self.exclusions): continue
                        
                        ppid = proc.info['ppid']
                        parent = psutil.Process(ppid).name().lower()
                        
                        # Trigger: Known spoofing behavior (e.g. Chrome spawning Shell)
                        if name in ["cmd.exe", "powershell.exe"] and parent in ["chrome.exe", "msedge.exe"]:
                            threat = (datetime.now().strftime("%H:%M:%S"), name, pid, parent, "PPID_SPOOF")
                            self.threat_history.append(threat)
                            self.after(0, lambda n=name, p=parent: self.dash_log.insert("0.0", f"ALERT: {n} spawned by {p} (Suspected Spoofing)\n"))
                        
                        self.seen_pids.add(pid)
                    
                except: pass
            time.sleep(0.5)

if __name__ == "__main__":
    app = CorvusEDR()
    app.mainloop()