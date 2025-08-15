"""
DripWipe – Final (safe) w/ "Hacking Panel" UI + Admin IP Logs
- Optimized "code rain" background (toggleable)
- Accordion-style menus inside tabs (Cleaner / Security)
- Admin Panel (Ctrl+Shift+D → password: dripadmin2025)
- Admin shortcut (Ctrl+A) to reveal Admin tab if logged-in user is admin
- HWID lock (read-only), accounts.json auto-create, logs, exports
- Silent IP & location logger on login (stored in ip_logs.json)
- Admin tools: View/Export IP logs, Active Sessions, HWID reset, Ban/Unban, Expiration, Events
- Safe cleaners + report-only scanner; NO spoofing or destructive/stealth features
"""

import os
import json
import time
import uuid
import hashlib
import platform
import datetime
import shutil
import subprocess
import threading
import ctypes
import socket
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog

# Optional sounds (Windows)
try:
    import winsound
    HAS_WINSOUND = True
except Exception:
    HAS_WINSOUND = False

# Optional extras
HAS_PSUTIL = False
try:
    import psutil
    HAS_PSUTIL = True
except Exception:
    HAS_PSUTIL = False

# --- Config & files ---
APP_DIR = os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_FILE = os.path.join(APP_DIR, "accounts.json")
LOGS_FILE = os.path.join(APP_DIR, "logs.json")
SETTINGS_FILE = os.path.join(APP_DIR, "settings.json")
SCANNER_DIR = os.path.join(APP_DIR, "scanner_reports")
EXPORT_DIR = os.path.join(APP_DIR, "exports")
QUAR_DIR = os.path.join(APP_DIR, "quarantine")
STARTUP_DISABLED_DIR = os.path.join(APP_DIR, "disabled_startup")
IP_LOGS_FILE = os.path.join(APP_DIR, "ip_logs.json")   # NEW: IP logs store

ADMIN_USERNAME = "dripkillaAdmin"
ADMIN_PASSWORD = "dripkilla"
ADMIN_KEY = "dripkillakeys"
ADMIN_PANEL_PASSWORD = "dripadmin2025"  # hotkey prompt password

os.makedirs(SCANNER_DIR, exist_ok=True)
os.makedirs(EXPORT_DIR, exist_ok=True)
os.makedirs(QUAR_DIR, exist_ok=True)
os.makedirs(STARTUP_DISABLED_DIR, exist_ok=True)

# --- Utilities ---
def now_ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

def load_json(path, default):
    if not os.path.exists(path):
        save_json(path, default)
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default

# --- Device fingerprint (read-only) ---
def get_machine_guid():
    if platform.system().lower() != "windows":
        return None
    try:
        import winreg
        reg_path = r"SOFTWARE\Microsoft\Cryptography"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as k:
            v, _ = winreg.QueryValueEx(k, "MachineGuid")
            return v
    except Exception:
        return None

def device_fingerprint():
    mg = get_machine_guid() or ""
    host = platform.node() or ""
    mac = hex(uuid.getnode())
    v = f"{mg}|{host}|{mac}"
    return hashlib.sha256(v.encode("utf-8")).hexdigest()

CURRENT_FP = device_fingerprint()

# --- Default settings ---
default_settings = {
    "theme": "green_matrix",     # dark_red, green_matrix, cyber_blue
    "code_rain": True,           # toggle optimized code rain
}

def ensure_defaults():
    # Create accounts.json if missing (500 sample users + admin)
    if not os.path.exists(ACCOUNTS_FILE):
        acct = {}
        base_date = datetime.date.today()
        for i in range(1, 501):
            # Alternate expirations: ~15 days (half-month) and 30 days (1 month)
            expiry_days = 15 if i % 2 == 0 else 30
            expiration = (base_date + datetime.timedelta(days=expiry_days)).strftime("%Y-%m-%d")
            acct[f"user{i:03d}"] = {
                "password": f"pass{i:03d}",
                "key": f"key{i:03d}",
                "hwid": None,
                "hwid_lock": True,
                "disabled": False,
                "expiration": expiration,
                "login_attempts": 3,
                "logs": []
            }
        acct[ADMIN_USERNAME] = {
            "password": ADMIN_PASSWORD,
            "key": ADMIN_KEY,
            "hwid": None,
            "hwid_lock": True,
            "disabled": False,
            "expiration": None,
            "login_attempts": 5,
            "logs": []
        }
        save_json(ACCOUNTS_FILE, acct)
    if not os.path.exists(LOGS_FILE):
        save_json(LOGS_FILE, {"events": []})
    if not os.path.exists(SETTINGS_FILE):
        save_json(SETTINGS_FILE, default_settings)
    if not os.path.exists(IP_LOGS_FILE):
        save_json(IP_LOGS_FILE, {"entries": [], "active_sessions": []})

# --- Events ---
events = load_json(LOGS_FILE, {"events": []})

def add_event(text):
    events.setdefault("events", []).append(f"{now_ts()} - {text}")
    if len(events["events"]) > 5000:
        events["events"] = events["events"][-5000:]
    try:
        save_json(LOGS_FILE, events)
    except Exception:
        pass

# --- Accounts helpers ---
def load_accounts():
    return load_json(ACCOUNTS_FILE, {})

def save_accounts(accounts_dict):
    save_json(ACCOUNTS_FILE, accounts_dict)

# --- IP & Geolocation helpers (safe, short timeouts) ---
def get_local_ips():
    ips = set()
    try:
        hostname = socket.gethostname()
        ips.add(socket.gethostbyname(hostname))
    except Exception:
        pass
    if HAS_PSUTIL:
        try:
            for ifname, addrs in psutil.net_if_addrs().items():
                for a in addrs:
                    if a.family == socket.AF_INET:
                        ips.add(a.address)
        except Exception:
            pass
    return sorted(ips)

def fetch_public_ip_info(timeout=2.5):
    """
    Try 3 providers with short timeouts.
    Returns dict with ip, city, region, country, country_name, org/isp, asn, loc(lat,lon), tz, source.
    """
    import urllib.request, json as _json
    urls = [
        ("ipapi", "https://ipapi.co/json/"),
        ("ifconfig", "https://ifconfig.me/all.json"),
        ("ipinfo", "https://ipinfo.io/json"),
    ]
    for provider, url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = _json.loads(resp.read().decode("utf-8", errors="ignore"))
            # Normalize
            if provider == "ipapi":
                return {
                    "ip": data.get("ip"),
                    "city": data.get("city"),
                    "region": data.get("region"),
                    "country": data.get("country"),
                    "country_name": data.get("country_name") or data.get("country"),
                    "org": data.get("org") or data.get("asn"),
                    "asn": data.get("asn"),
                    "loc": f"{data.get('latitude')},{data.get('longitude')}" if data.get("latitude") else None,
                    "tz": data.get("timezone"),
                    "source": "ipapi.co",
                }
            if provider == "ifconfig":
                return {
                    "ip": data.get("ip_addr"),
                    "city": None,
                    "region": None,
                    "country": None,
                    "country_name": None,
                    "org": data.get("remote_host"),
                    "asn": None,
                    "loc": None,
                    "tz": None,
                    "source": "ifconfig.me",
                }
            if provider == "ipinfo":
                loc = data.get("loc")
                return {
                    "ip": data.get("ip"),
                    "city": data.get("city"),
                    "region": data.get("region"),
                    "country": data.get("country"),
                    "country_name": data.get("country"),
                    "org": data.get("org"),
                    "asn": None,
                    "loc": loc,
                    "tz": data.get("timezone"),
                    "source": "ipinfo.io",
                }
        except Exception:
            continue
    return {
        "ip": None, "city": None, "region": None, "country": None, "country_name": None,
        "org": None, "asn": None, "loc": None, "tz": None, "source": None
    }

def load_ip_logs():
    return load_json(IP_LOGS_FILE, {"entries": [], "active_sessions": []})

def save_ip_logs(data):
    save_json(IP_LOGS_FILE, data)

def log_ip_for_user(username, hwid):
    logs = load_ip_logs()
    pub = fetch_public_ip_info()
    entry = {
        "ts": now_ts(),
        "username": username,
        "hwid": hwid,
        "public_ip": pub.get("ip"),
        "city": pub.get("city"),
        "region": pub.get("region"),
        "country": pub.get("country_name") or pub.get("country"),
        "org": pub.get("org"),
        "asn": pub.get("asn"),
        "loc": pub.get("loc"),
        "tz": pub.get("tz"),
        "source": pub.get("source"),
        "local_ips": get_local_ips(),
    }
    logs.setdefault("entries", []).append(entry)
    # trim to last 5000
    logs["entries"] = logs["entries"][-5000:]
    save_ip_logs(logs)
    add_event(f"IP logged for {username}: {entry.get('public_ip')} {entry.get('city') or ''} {entry.get('country') or ''}")
    return entry

def add_active_session(username, snapshot):
    logs = load_ip_logs()
    logs.setdefault("active_sessions", [])
    # replace any existing session for this username
    logs["active_sessions"] = [s for s in logs["active_sessions"] if s.get("username") != username]
    logs["active_sessions"].append({
        "username": username,
        "login_ts": now_ts(),
        "snapshot": snapshot,  # public ip, location, etc.
    })
    save_ip_logs(logs)

def remove_active_session(username):
    logs = load_ip_logs()
    logs["active_sessions"] = [s for s in logs.get("active_sessions", []) if s.get("username") != username]
    save_ip_logs(logs)

# --- Heuristic scanner (report-only) ---
def sha256_of_file(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

def heuristic_scan(user, callback=None):
    tokens = ["cheat","injector","redengine","eulen","susano","macho","tz","keyser"]
    paths = [
        os.path.expandvars(r"%APPDATA%"),
        os.path.expandvars(r"%LOCALAPPDATA%"),
        r"C:\\ProgramData"
    ]
    findings = []
    for base in paths:
        if not base or not os.path.exists(base):
            continue
        for root, dirs, files in os.walk(base):
            # quick cap per folder to keep scanning fast
            dirs[:] = dirs[:80]
            files = files[:140]
            for d in list(dirs):
                if any(tok in d.lower() for tok in tokens):
                    p = os.path.join(root, d)
                    findings.append({"type":"dir","path":p})
                    if callback: callback(f"Found dir: {p}")
            for f in files:
                fp = os.path.join(root, f)
                try:
                    if any(tok in f.lower() for tok in tokens):
                        findings.append({"type":"file","path":fp,"sha256":sha256_of_file(fp)})
                        if callback: callback(f"Found file: {fp}")
                    else:
                        attrs = ctypes.windll.kernel32.GetFileAttributesW(fp)
                        if attrs != -1 and (attrs & 2):  # hidden
                            findings.append({"type":"hidden","path":fp,"sha256":sha256_of_file(fp)})
                            if callback: callback(f"Found hidden: {fp}")
                except Exception:
                    continue
    # sorted & limited for UI
    findings = findings[:800]
    add_event(f"{user} ran heuristic scanner: {len(findings)} findings")
    return findings

# --- Cleaner primitives ---
def clean_temp_and_caches(callback=None):
    paths = [
        os.path.expandvars(r"%TEMP%"),
        os.path.expandvars(r"%LOCALAPPDATA%\\Temp"),
        os.path.expandvars(r"%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Cache"),
        os.path.expandvars(r"%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Cache"),
        os.path.expandvars(r"%APPDATA%\\Microsoft\\Windows\\Recent")
    ]
    removed = 0
    for base in paths:
        if not base: continue
        if os.path.exists(base):
            for entry in os.listdir(base)[:2000]:  # soft cap for speed
                full = os.path.join(base, entry)
                try:
                    if os.path.isfile(full):
                        os.remove(full); removed += 1
                        if callback: callback(f"Removed file: {full}")
                    else:
                        shutil.rmtree(full, ignore_errors=True); removed += 1
                        if callback: callback(f"Removed folder: {full}")
                except Exception as e:
                    if callback: callback(f"Skipped {full}: {e}")
    add_event(f"Temp/cache cleanup done (~{removed} items)")
    return removed

def clean_old_crash_dumps(days=7, callback=None):
    dump_paths = [r"C:\\Windows\\Minidump", r"C:\\Windows\\memory.dmp"]
    cutoff = datetime.datetime.now() - datetime.timedelta(days=days)
    deleted = 0
    for p in dump_paths:
        if os.path.exists(p):
            if os.path.isfile(p):
                try:
                    m = datetime.datetime.fromtimestamp(os.path.getmtime(p))
                    if m < cutoff:
                        os.remove(p); deleted += 1
                        if callback: callback(f"Deleted: {p}")
                except Exception as e:
                    if callback: callback(f"Error: {p} {e}")
            else:
                for root, dirs, files in os.walk(p):
                    for f in files:
                        fp = os.path.join(root, f)
                        try:
                            m = datetime.datetime.fromtimestamp(os.path.getmtime(fp))
                            if m < cutoff:
                                os.remove(fp); deleted += 1
                                if callback: callback(f"Deleted: {fp}")
                        except Exception:
                            continue
    add_event(f"Old crash dumps cleanup: deleted {deleted} (>{days}d)")
    return deleted

def flush_dns(callback=None):
    try:
        subprocess.run("ipconfig /flushdns", shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        add_event("Flushed DNS cache")
        if callback: callback("Flushed DNS cache")
        return True
    except Exception as e:
        add_event(f"Failed flush DNS: {e}")
        if callback: callback(f"Failed flush DNS: {e}")
        return False

# --- Process listing & kill (security tab) ---
def list_processes():
    try:
        out = subprocess.check_output(["tasklist"], shell=True, stderr=subprocess.DEVNULL, universal_newlines=True)
        lines = out.splitlines()
        procs = []
        for line in lines[3:]:
            parts = line.split()
            if parts:
                procs.append(parts[0])
        return list(dict.fromkeys(procs))
    except Exception:
        return []

def kill_process(name):
    try:
        subprocess.run(f"taskkill /f /im {name}", shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        add_event(f"Terminated process: {name}")
        return True
    except Exception as e:
        add_event(f"Failed terminate {name}: {e}")
        return False

# --- Access logic ---
def is_account_accessible(username, accounts):
    acc = accounts.get(username)
    if not acc:
        return False, "User not found"
    if acc.get("disabled"): return False, "Account disabled"
    if acc.get("expiration"):
        try:
            if datetime.date.today() > datetime.datetime.strptime(acc["expiration"], "%Y-%m-%d").date():
                return False, "Account expired"
        except Exception:
            pass
    # hwid_lock flag per account
    if acc.get("hwid_lock", True):
        if acc.get("hwid") is None:
            return True, "Not bound - will bind on first successful login"
        if acc.get("hwid") != CURRENT_FP:
            return False, "Device mismatch. Access denied."
    return True, "Access OK"

# --- Optimized "code rain" background ---
class CodeRainLite(tk.Canvas):
    THEME = {
        "green_matrix": ("#000000", "#00ff66"),
        "dark_red": ("#000000", "#ff4d4d"),
        "cyber_blue": ("#02030a", "#00b7ff"),
    }
    def __init__(self, parent, width, height, theme="green_matrix", font_size=14, speed=70):
        super().__init__(parent, width=width, height=height, highlightthickness=0)
        self.w, self.h = width, height
        self.font_size = font_size
        self.speed = speed
        self.base, self.fg = self.THEME.get(theme, self.THEME["green_matrix"])
        self.configure(bg=self.base)
        self.cols = max(2, self.w // (self.font_size))
        self.chars = list("01abcdefghijklmnopqrstuvwxyz0123456789<>{}[]/\\|!@#$%^&*()")
        import random
        self.drops = [random.randint(-20, self.h // self.font_size) for _ in range(self.cols)]
        self.running = False
        self.after_id = None

    def set_theme(self, theme):
        self.base, self.fg = self.THEME.get(theme, self.THEME["green_matrix"])
        self.configure(bg=self.base)

    def start(self):
        if self.running: return
        self.running = True
        self._tick()

    def stop(self):
        self.running = False
        if self.after_id: self.after_cancel(self.after_id)
        self.after_id = None

    def _tick(self):
        if not self.running: return
        self.delete("rain")
        import random
        for i in range(0, self.cols, 2):  # draw every other column for perf
            x = i * self.font_size
            y = self.drops[i] * self.font_size
            ch = random.choice(self.chars)
            self.create_text(x, y, text=ch, anchor="nw", fill=self.fg, font=("Consolas", self.font_size, "bold"), tag="rain")
            if y > self.h and random.random() > 0.975:
                self.drops[i] = 0
            self.drops[i] += 1
        # faint fade using stipple rectangle (cheap)
        self.create_rectangle(0, 0, self.w, self.h, fill=self.base, stipple="gray25", outline="", tag="rain")
        self.after_id = self.after(self.speed, self._tick)

# --- Collapsible (Accordion) component ---
class Collapsible(tk.Frame):
    def __init__(self, master, title, *args, **kwargs):
        super().__init__(master, *args, **kwargs)
        self._open = tk.BooleanVar(value=False)
        self.header = tk.Frame(self, bg="#121212")
        self.header.pack(fill="x")
        self.btn = tk.Button(self.header, text=f"▶  {title}", anchor="w", relief="flat", bg="#121212", fg="#e6e6e6", command=self.toggle)
        self.btn.pack(fill="x", padx=4, pady=2)
        self.body = tk.Frame(self, bg="#1a1a1a")

    def toggle(self):
        if self._open.get():
            self.body.forget()
            self._open.set(False)
            self.btn.config(text=self.btn.cget("text").replace("▼","▶"))
        else:
            self.body.pack(fill="x")
            self._open.set(True)
            self.btn.config(text=self.btn.cget("text").replace("▶","▼"))

# --- Main App ---
class DripWipeApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("DripWipe – Hacking Panel (Safe)")
        self.geometry("1000x720")
        self.resizable(False, False)

        ensure_defaults()
        self.settings = load_json(SETTINGS_FILE, default_settings)
        self.accounts = load_accounts()
        self.current_user = None

        # Background layer (code rain)
        self.bg = CodeRainLite(self, width=1000, height=720, theme=self.settings.get("theme","green_matrix"), font_size=14, speed=70)
        self.bg.place(x=0, y=0, relwidth=1, relheight=1)
        if self.settings.get("code_rain", True):
            self.bg.start()

        # Overlay
        self.overlay = tk.Frame(self, bg="#0f0f0f")
        self.overlay.place(relx=0.02, rely=0.03, relwidth=0.96, relheight=0.94)

        title = tk.Label(self.overlay, text="DripWipe – Safe Cleaner", fg="#a8ffbf", bg="#0f0f0f", font=("Segoe UI", 16, "bold"))
        title.pack(pady=(10,4))
        self.sec_label = tk.Label(self.overlay, text="🔒 Not signed in", fg="#dddddd", bg="#0f0f0f", font=("Segoe UI",10))
        self.sec_label.pack()

        main_pane = tk.PanedWindow(self.overlay, orient="horizontal", sashrelief="raised", bg="#0f0f0f")
        main_pane.pack(fill="both", expand=True, padx=12, pady=12)

        # Left notebook
        left = tk.Frame(main_pane, bg="#121212")
        self.notebook = ttk.Notebook(left)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=8)
        self.tab_cleaner = tk.Frame(self.notebook, bg="#1a1a1a")
        self.tab_security = tk.Frame(self.notebook, bg="#0d1b2a")
        self.tab_admin = tk.Frame(self.notebook, bg="#151515")
        self.notebook.add(self.tab_cleaner, text="Cleaner")
        self.notebook.add(self.tab_security, text="Security")
        left.pack(fill="both", expand=True)
        main_pane.add(left, minsize=660)

        # Right panel (monitor + log)
        right = tk.Frame(main_pane, bg="#0b0b0b")
        tk.Label(right, text="System Monitor", fg="#8ee6ff", bg="#0b0b0b", font=("Segoe UI",11,"bold")).pack(anchor="nw", padx=8, pady=(8,0))
        self.monitor_label = tk.Label(right, text="Initializing...", fg="#e6f7ff", bg="#0b0b0b", font=("Segoe UI",10))
        self.monitor_label.pack(anchor="nw", padx=8, pady=6)
        tk.Label(right, text="Output Log", fg="#ffb3b3", bg="#0b0b0b", font=("Segoe UI",11,"bold")).pack(anchor="nw", padx=8, pady=(8,0))
        self.output_box = tk.Text(right, height=26, width=38, bg="#070707", fg="#e6e6e6")
        self.output_box.pack(padx=8, pady=6, fill="y")
        self.output_box.config(state="disabled")
        main_pane.add(right, minsize=300)

        # Login frame
        self.login_frame = tk.Frame(self.overlay, bg="#0f0f0f")
        self.login_frame.place(relx=0.02, rely=0.86, relwidth=0.96, relheight=0.12)
        tk.Label(self.login_frame, text="Username:", fg="#ffffff", bg="#0f0f0f").grid(row=0, column=0, padx=6, pady=6, sticky="e")
        tk.Label(self.login_frame, text="Password:", fg="#ffffff", bg="#0f0f0f").grid(row=1, column=0, padx=6, pady=6, sticky="e")
        tk.Label(self.login_frame, text="Unlock Key:", fg="#ffffff", bg="#0f0f0f").grid(row=2, column=0, padx=6, pady=6, sticky="e")
        self.ent_user = tk.Entry(self.login_frame, width=20)
        self.ent_pass = tk.Entry(self.login_frame, show="*", width=20)
        self.ent_key = tk.Entry(self.login_frame, width=20)
        self.ent_user.grid(row=0, column=1, padx=6, pady=4)
        self.ent_pass.grid(row=1, column=1, padx=6, pady=4)
        self.ent_key.grid(row=2, column=1, padx=6, pady=4)
        tk.Button(self.login_frame, text="Login", bg="#1f7a1f", fg="#fff", command=self.login).grid(row=0, column=2, rowspan=3, padx=10, pady=4, ipadx=8, ipady=4)
        tk.Button(self.login_frame, text="Toggle Code Rain", bg="#333", fg="#fff", command=self.toggle_rain).grid(row=0, column=3, padx=6)
        tk.Button(self.login_frame, text="Settings", bg="#333", fg="#fff", command=self.open_settings).grid(row=0, column=4, padx=6)

        # Build tabs with accordion sections
        self.build_cleaner_tab()
        self.build_security_tab()

        # Admin shortcuts
        self.bind_all("<Control-Shift-D>", self.admin_hotkey_shortcut)  # password prompt
        self.bind_all("<Control-a>", self.quick_admin_open)             # open if admin logged in

        # Monitor loop
        self._monitor_running = True
        self.after(1000, self._update_monitor)
        self.log_output("DripWipe ready.")

        # Close hook: ensure active session is cleaned up
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # --- UI helpers ---
    def log_output(self, text):
        self.output_box.config(state="normal")
        self.output_box.insert("end", f"{now_ts()} - {text}\n")
        self.output_box.see("end")
        self.output_box.config(state="disabled")
        add_event(text)

    # --- Monitor ---
    def _update_monitor(self):
        if not self._monitor_running:
            return
        try:
            if HAS_PSUTIL:
                cpu = psutil.cpu_percent(interval=None)
                mem = psutil.virtual_memory()
                disk = psutil.disk_usage(os.path.expanduser("~"))
                uptime = time.time() - psutil.boot_time()
                up = str(datetime.timedelta(seconds=int(uptime)))
                s = f"CPU: {cpu}%  |  RAM: {mem.percent}% ({mem.used//1024//1024}MB/{mem.total//1024//1024}MB)\nDisk (Home): {disk.percent}%\nUptime: {up}"
            else:
                s = "psutil not installed — limited system info."
            self.monitor_label.config(text=s)
        except Exception as e:
            self.monitor_label.config(text=f"Monitor error: {e}")
        finally:
            self.after(1500, self._update_monitor)

    # --- Background toggle ---
    def toggle_rain(self):
        on = self.settings.get("code_rain", True)
        if on:
            self.bg.stop()
            self.settings["code_rain"] = False
        else:
            self.bg.start()
            self.settings["code_rain"] = True
        save_json(SETTINGS_FILE, self.settings)

    # --- Quick admin open (Ctrl+A) ---
    def quick_admin_open(self, event=None):
        if self.current_user == ADMIN_USERNAME:
            if "Admin" not in [self.notebook.tab(t, "text") for t in self.notebook.tabs()]:
                self.notebook.add(self.tab_admin, text="Admin")
                self.build_admin_tab()
            for t in self.notebook.tabs():
                if self.notebook.tab(t, "text") == "Admin":
                    self.notebook.select(t)
                    break
            self.enter_admin_theme()

    def enter_admin_theme(self):
        # Subtle visual cue when admin is active
        self.bg.set_theme("green_matrix")
        if not self.settings.get("code_rain", True):
            self.bg.start()

    # --- Login ---
    def login(self):
        u = self.ent_user.get().strip()
        p = self.ent_pass.get().strip()
        k = self.ent_key.get().strip()
        if not u:
            messagebox.showwarning("Input", "Enter username"); return
        accounts = load_accounts()
        if u not in accounts:
            messagebox.showerror("Login Failed", "User not found.")
            add_event(f"Unknown login attempt: {u}")
            return
        acc = accounts[u]
        if acc.get("disabled"):
            messagebox.showerror("Login Failed", "Account disabled.")
            add_event(f"Attempt login to disabled account: {u}")
            return
        if p != acc.get("password") or k != acc.get("key"):
            acc["login_attempts"] = max(0, acc.get("login_attempts", 3) - 1)
            save_accounts(accounts)
            messagebox.showerror("Login Failed", f"Invalid credentials. Attempts left: {acc['login_attempts']}")
            add_event(f"{u} invalid credentials attempt")
            if acc["login_attempts"] <= 0:
                acc["disabled"] = True
                add_event(f"{u} disabled due to failed attempts")
                save_accounts(accounts)
            return
        ok, reason = is_account_accessible(u, accounts)
        if not ok:
            if reason.startswith("Not bound"):
                if messagebox.askyesno("Bind Device", "Account not bound. Bind to THIS device now?"):
                    accounts[u]["hwid"] = CURRENT_FP
                    accounts[u]["login_attempts"] = 3
                    accounts[u].setdefault("logs", []).append(f"{now_ts()} - BOUND")
                    add_event(f"{u} bound to device on first login")
                    save_accounts(accounts)
                else:
                    add_event(f"{u} cancelled binding")
                    return
            else:
                messagebox.showerror("Access Denied", reason)
                add_event(f"{u} denied login: {reason}")
                return
        # success
        self.current_user = u
        acc["login_attempts"] = 3
        acc.setdefault("logs", []).append(f"{now_ts()} - LOGIN SUCCESS")
        save_accounts(accounts)
        self.sec_label.config(text=f"🔒 Logged in as: {u} ({'admin' if u==ADMIN_USERNAME else 'user'})")
        add_event(f"{u} logged in")

        # NEW: IP logging & active session snapshot
        snapshot = log_ip_for_user(u, accounts[u].get("hwid"))
        add_active_session(u, snapshot)

        # Admin UI handling
        if u == ADMIN_USERNAME and "Admin" not in [self.notebook.tab(i, option="text") for i in self.notebook.tabs()]:
            self.notebook.add(self.tab_admin, text="Admin")
            self.build_admin_tab()
            for t in self.notebook.tabs():
                if self.notebook.tab(t, "text") == "Admin":
                    self.notebook.select(t); break
            self.enter_admin_theme()

        # clear entries
        self.ent_user.delete(0, 'end'); self.ent_pass.delete(0, 'end'); self.ent_key.delete(0, 'end')

    # --- Cleaner tab (Accordion) ---
    def build_cleaner_tab(self):
        frm = self.tab_cleaner
        for w in frm.winfo_children(): w.destroy()
        tk.Label(frm, text="Cleaner – Hacking Panel", fg="#ffcccc", bg="#1a1a1a", font=("Segoe UI", 16, "bold")).pack(pady=6, anchor="w", padx=8)

        sec1 = Collapsible(frm, "Quick Clean")
        sec1.pack(fill="x", padx=8, pady=4)
        s1 = sec1.body
        tk.Button(s1, text="Clean Temp & Caches", width=30, bg="#b30000", fg="white", command=self.ui_clean_temp).grid(row=0,column=0,padx=6,pady=6,sticky="w")
        tk.Button(s1, text="Clean Recent Files", width=30, bg="#b30000", fg="white", command=self.ui_clean_recent).grid(row=0,column=1,padx=6,pady=6,sticky="w")
        tk.Button(s1, text="Empty Recycle Bin", width=30, bg="#b30000", fg="white", command=self.ui_empty_recycle).grid(row=0,column=2,padx=6,pady=6,sticky="w")

        sec2 = Collapsible(frm, "Deep Clean")
        sec2.pack(fill="x", padx=8, pady=4)
        s2 = sec2.body
        tk.Button(s2, text="Clean Old Crash Dumps", width=30, bg="#b30000", fg="white", command=self.ui_clean_crash).grid(row=0,column=0,padx=6,pady=6,sticky="w")
        tk.Button(s2, text="Preview & Clear Run History", width=30, bg="#b30000", fg="white", command=self.ui_preview_runmru).grid(row=0,column=1,padx=6,pady=6,sticky="w")
        tk.Button(s2, text="Run All (confirm)", width=30, bg="#b30000", fg="white", command=self.ui_run_all).grid(row=0,column=2,padx=6,pady=6,sticky="w")

        sec3 = Collapsible(frm, "Network Tools")
        sec3.pack(fill="x", padx=8, pady=4)
        s3 = sec3.body
        tk.Button(s3, text="Flush DNS", width=30, bg="#005f99", fg="white", command=self.ui_flush_dns).grid(row=0,column=0,padx=6,pady=6,sticky="w")

    # --- Security tab (Accordion) ---
    def build_security_tab(self):
        frm = self.tab_security
        for w in frm.winfo_children(): w.destroy()
        tk.Label(frm, text="Security – Hacking Panel", bg="#0d1b2a", fg="#bfe6ff", font=("Segoe UI",14,"bold")).pack(pady=6, anchor="w", padx=8)

        sec1 = Collapsible(frm, "Scanner & Monitor")
        sec1.pack(fill="x", padx=8, pady=4)
        s1 = sec1.body
        tk.Button(s1, text="Run Heuristic Scanner (Report-only)", width=36, bg="#2b7bbf", fg="#fff", command=self.ui_run_scanner_panel).grid(row=0,column=0,padx=6,pady=6,sticky="w")
        tk.Button(s1, text="Process Monitor (tasklist)", width=30, bg="#2b7bbf", fg="#fff", command=self.ui_process_monitor).grid(row=0,column=1,padx=6,pady=6,sticky="w")

        sec2 = Collapsible(frm, "Process Control")
        sec2.pack(fill="x", padx=8, pady=4)
        s2 = sec2.body
        tk.Button(s2, text="Terminate Selected Process", width=30, bg="#2b7bbf", fg="#fff", command=self.ui_kill_process).grid(row=0,column=0,padx=6,pady=6,sticky="w")

        sec3 = Collapsible(frm, "Spoofing (Disabled for Safety)")
        sec3.pack(fill="x", padx=8, pady=4)
        s3 = sec3.body
        tk.Button(s3, text="HWID Spoof (Disabled)", width=30, state="disabled").grid(row=0,column=0,padx=6,pady=6,sticky="w")
        tk.Button(s3, text="MAC Spoof (Disabled)", width=30, state="disabled").grid(row=0,column=1,padx=6,pady=6,sticky="w")

    # --- Enhanced Scanner Panel (pretty results) ---
    def ui_run_scanner_panel(self):
        user = self.current_user or "guest"
        self.log_output(f"Scanner: Running heuristic scan (report-only) for {user}")
        def job():
            findings = heuristic_scan(user, callback=self.log_output)
            self.after(0, lambda: self._open_scanner_window(findings))
        threading.Thread(target=job, daemon=True).start()

    def _open_scanner_window(self, findings):
        w = tk.Toplevel(self); w.geometry("860x520"); w.title("Heuristic Scanner – Findings")
        top = tk.Frame(w, bg="#101010"); top.pack(fill="x")
        tk.Label(top, text=f"Findings: {len(findings)}", bg="#101010", fg="#b3ffcc", font=("Segoe UI", 12, "bold")).pack(side="left", padx=10, pady=8)
        btnf = tk.Frame(top, bg="#101010"); btnf.pack(side="right")
        tk.Button(btnf, text="Export to File", command=lambda: self._export_findings(findings)).pack(side="right", padx=6, pady=6)

        cols = ("Type","Path","SHA256")
        tree = ttk.Treeview(w, columns=cols, show="headings")
        for c,wid in zip(cols, (90, 540, 210)):
            tree.heading(c, text=c)
            tree.column(c, width=wid, anchor="w")
        tree.pack(fill="both", expand=True)

        for it in findings:
            tree.insert("", "end", values=(it.get("type",""), it.get("path",""), (it.get("sha256") or "")))

    def _export_findings(self, findings):
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        fn = os.path.join(SCANNER_DIR, f"scan_{(self.current_user or 'guest')}_{ts}.csv")
        try:
            import csv
            with open(fn, "w", newline='', encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["type","path","sha256"]) 
                for it in findings:
                    w.writerow([it.get("type",""), it.get("path",""), it.get("sha256") or ""])
            add_event(f"Scanner export -> {fn}")
            messagebox.showinfo("Exported", f"Findings exported to:\n{fn}")
        except Exception as e:
            messagebox.showerror("Export Failed", str(e))

    # --- Cleaner actions ---
    def ui_clean_temp(self):
        self.log_output("Cleaner: Running temp/cache cleanup...")
        def job():
            removed = clean_temp_and_caches(callback=self.log_output)
            self.log_output(f"Temp/cache cleanup finished (~{removed})")
        threading.Thread(target=job, daemon=True).start()

    def ui_clean_crash(self):
        days = simpledialog.askinteger("Crash Dumps", "Delete crash dumps older than how many days?", initialvalue=7, minvalue=1, maxvalue=365)
        if days is None: return
        if not messagebox.askyesno("Confirm", f"Delete crash dumps older than {days} days?"):
            return
        self.log_output("Cleaner: Cleaning old crash dumps...")
        def job():
            deleted = clean_old_crash_dumps(days=days, callback=self.log_output)
            self.log_output(f"Deleted {deleted} crash dump files")
        threading.Thread(target=job, daemon=True).start()

    def ui_preview_runmru(self):
        try:
            import winreg
        except Exception:
            messagebox.showinfo("RunMRU", "Registry not available on this platform.")
            return
        # preview
        path = r"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU"
        entries = []
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, i)
                        entries.append((name, val)); i += 1
                    except OSError:
                        break
        except FileNotFoundError:
            entries = []
        if not entries:
            messagebox.showinfo("RunMRU", "No Run history entries found.")
            return
        txt = "\n".join([f"{n} : {v}" for n, v in entries])
        w = tk.Toplevel(self); w.geometry("800x450"); w.title("RunMRU Preview")
        t = tk.Text(w); t.insert("1.0", txt); t.config(state="disabled"); t.pack(expand=True, fill="both")
        if messagebox.askyesno("Delete?", f"Delete these {len(entries)} entries?"):
            deleted = 0
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_ALL_ACCESS) as k:
                    for name, _ in entries:
                        try:
                            winreg.DeleteValue(k, name); deleted += 1
                            self.log_output(f"Deleted RunMRU value: {name}")
                        except Exception as e:
                            self.log_output(f"Failed delete {name}: {e}")
            except Exception as e:
                self.log_output(f"Failed open key for delete: {e}")
            if deleted: add_event(f"Deleted {deleted} RunMRU entries")
            messagebox.showinfo("Deleted", f"Deleted {deleted} entries")

    def ui_flush_dns(self):
        self.log_output("Network: Flushing DNS...")
        ok = flush_dns(callback=self.log_output)
        if ok:
            messagebox.showinfo("DNS", "DNS cache flushed.")
        else:
            messagebox.showerror("DNS", "Failed to flush DNS")

    def ui_run_all(self):
        if not messagebox.askyesno("Run All", "Run full cleanup sequence? This will modify files (confirm)"):
            return
        def job():
            self.log_output("Runner: Full cleanup sequence starting")
            removed = clean_temp_and_caches(callback=self.log_output)
            self.log_output(f"Temp cleanup approx: {removed}")
            if messagebox.askyesno("Crash Dumps", "Delete crash dumps older than 7 days?"):
                deleted = clean_old_crash_dumps(days=7, callback=self.log_output)
                self.log_output(f"Crash dumps deleted: {deleted}")
            ok = flush_dns(callback=self.log_output)
            findings = heuristic_scan(self.current_user or "guest", callback=self.log_output)
            self.log_output(f"RUN ALL done: temp~{removed}, scanner~{len(findings)}")
        threading.Thread(target=job, daemon=True).start()

    def ui_clean_recent(self):
        recent = os.path.expandvars(r"%APPDATA%\\Microsoft\\Windows\\Recent")
        if not os.path.exists(recent):
            messagebox.showinfo("Recent", "No Recent folder found.")
            return
        count = 0
        for f in os.listdir(recent)[:2000]:
            try:
                fp = os.path.join(recent, f)
                if os.path.isfile(fp):
                    os.remove(fp); count += 1
                    self.log_output(f"Deleted recent: {fp}")
            except Exception:
                continue
        add_event(f"{self.current_user or 'guest'} cleaned Recent: {count}")
        messagebox.showinfo("Recent", f"Deleted approx: {count} items")

    def ui_empty_recycle(self):
        try:
            subprocess.run('PowerShell -NoProfile -Command "Clear-RecycleBin -Force"', shell=True)
            add_event(f"{self.current_user or 'guest'} emptied Recycle Bin")
            messagebox.showinfo("Recycle Bin", "Recycle Bin emptied.")
        except Exception as e:
            messagebox.showerror("Recycle Bin", f"Failed: {e}")

    # --- Security helpers ---
    def ui_process_monitor(self):
        procs = list_processes()
        if not procs:
            messagebox.showinfo("Processes", "No processes detected (or failed to enumerate).")
            return
        win = tk.Toplevel(self); win.geometry("500x600"); win.title("Process Monitor")
        lst = tk.Listbox(win, selectmode="single")
        for p in procs:
            lst.insert("end", p)
        lst.pack(fill="both", expand=True, padx=8, pady=8)
        def refresh():
            lst.delete(0, 'end')
            for p in list_processes(): lst.insert("end", p)
        tk.Button(win, text="Refresh", command=refresh).pack(pady=4)
        tk.Button(win, text="Close", command=win.destroy).pack(pady=4)

    def ui_kill_process(self):
        name = simpledialog.askstring("Terminate Process", "Enter process name to terminate (e.g. bad.exe):")
        if not name: return
        if not messagebox.askyesno("Confirm", f"Terminate process {name}?"):
            return
        ok = kill_process(name)
        if ok:
            messagebox.showinfo("Terminated", f"Process {name} terminated (if running).")
            self.log_output(f"Attempted to terminate {name}")
        else:
            messagebox.showerror("Failed", f"Failed to terminate {name}")
            self.log_output(f"Failed to terminate {name}")

    # --- Admin tab & features ---
    def build_admin_tab(self):
        frm = self.tab_admin
        for w in frm.winfo_children(): w.destroy()
        tk.Label(frm, text="Admin Tools", bg="#151515", fg="#9cffb7", font=("Segoe UI",12,"bold")).pack(pady=8)

        row = tk.Frame(frm, bg="#151515"); row.pack(pady=2)
        tk.Button(row, text="Manage Accounts", width=24, bg="#2f2f2f", fg="#fff", command=self.admin_manage_accounts).pack(side="left", padx=6, pady=6)
        tk.Button(row, text="View Event Logs", width=24, bg="#2f2f2f", fg="#fff", command=self.admin_view_events).pack(side="left", padx=6, pady=6)
        tk.Button(row, text="Export Events", width=24, bg="#2f2f2f", fg="#fff", command=self.admin_export_events).pack(side="left", padx=6, pady=6)

        # NEW: IP tools row
        row2 = tk.Frame(frm, bg="#151515"); row2.pack(pady=2)
        tk.Button(row2, text="View IP & Location Logs", width=24, bg="#195d36", fg="#fff", command=self.admin_view_ip_logs).pack(side="left", padx=6, pady=6)
        tk.Button(row2, text="Export IP Logs (CSV)", width=24, bg="#195d36", fg="#fff", command=self.admin_export_ip_logs).pack(side="left", padx=6, pady=6)
        tk.Button(row2, text="Active Sessions", width=24, bg="#195d36", fg="#fff", command=self.admin_view_active_sessions).pack(side="left", padx=6, pady=6)

    def admin_manage_accounts(self):
        win = tk.Toplevel(self); win.geometry("1000x700"); win.title("Admin - Manage Accounts")
        frame = tk.Frame(win); frame.pack(fill="both", expand=True)
        cols = ("username","password","key","hwid","hwid_lock","disabled","expiration")
        tree = ttk.Treeview(frame, columns=cols, show="headings", height=18)
        for c in cols:
            tree.heading(c, text=c)
            tree.column(c, width=140 if c!="hwid" else 300)
        tree.pack(pady=6, fill="both", expand=True)
        ac = load_accounts()
        for u,d in ac.items():
            tree.insert("", "end", iid=u, values=(u, d.get("password"), d.get("key"), (d.get("hwid") or "")[:200], str(d.get("hwid_lock", True)), "Disabled" if d.get("disabled") else "Enabled", d.get("expiration") or "None"))

        def sel():
            s = tree.selection()
            if not s:
                messagebox.showwarning("Select","Select a user"); return None
            return s[0]

        def reset_hwid():
            s = sel(); 
            if not s: return
            if not messagebox.askyesno("Confirm", f"Reset HWID binding for {s}?"):
                return
            ac = load_accounts()
            ac[s]["hwid"] = None
            save_accounts(ac)
            add_event(f"Admin reset HWID for {s}")
            messagebox.showinfo("Done", "HWID reset")
            win.destroy(); self.admin_manage_accounts()

        def toggle_hwid_lock():
            s = sel()
            if not s: return
            ac = load_accounts()
            cur = ac[s].get("hwid_lock", True)
            ac[s]["hwid_lock"] = not cur
            save_accounts(ac)
            add_event(f"Admin toggled hwid_lock={not cur} for {s}")
            messagebox.showinfo("Done", f"HWID lock set to {not cur} for {s}")
            win.destroy(); self.admin_manage_accounts()

        def toggle_disable():
            s = sel(); 
            if not s: return
            ac = load_accounts()
            ac[s]["disabled"] = not ac[s].get("disabled", False)
            save_accounts(ac)
            add_event(f"Admin toggled disabled={ac[s]['disabled']} for {s}")
            messagebox.showinfo("Done","Toggled")
            win.destroy(); self.admin_manage_accounts()

        def view_logs_user():
            s = sel(); 
            if not s: return
            ls = load_accounts()[s].get("logs", [])
            if not ls:
                messagebox.showinfo("Logs", "No logs for this user"); return
            lw = tk.Toplevel(win); lw.geometry("700x500"); lw.title(f"Logs - {s}")
            tx = tk.Text(lw); tx.insert("1.0", "\n".join(ls)); tx.config(state="disabled"); tx.pack(expand=True, fill="both")

        def edit_exp():
            s = sel(); 
            if not s: return
            cur = load_accounts()[s].get("expiration") or ""
            new = simpledialog.askstring("Expiration", f"New expiration for {s} (YYYY-MM-DD) blank to clear", initialvalue=cur)
            if new == "": new = None
            elif new:
                try:
                    datetime.datetime.strptime(new, "%Y-%m-%d")
                except Exception:
                    messagebox.showerror("Invalid", "Use YYYY-MM-DD"); return
            ac = load_accounts()
            ac[s]["expiration"] = new; save_accounts(ac); add_event(f"Admin set expiration for {s} -> {new}"); messagebox.showinfo("Done","Expiration updated"); win.destroy(); self.admin_manage_accounts()

        btnf = tk.Frame(frame); btnf.pack(pady=6)
        tk.Button(btnf, text="Reset HWID", command=reset_hwid).grid(row=0,column=0,padx=6)
        tk.Button(btnf, text="Toggle HWID Lock", command=toggle_hwid_lock).grid(row=0,column=1,padx=6)
        tk.Button(btnf, text="Disable/Enable", command=toggle_disable).grid(row=0,column=2,padx=6)
        tk.Button(btnf, text="View Logs (user)", command=view_logs_user).grid(row=0,column=3,padx=6)
        tk.Button(btnf, text="Edit Expiration", command=edit_exp).grid(row=0,column=4,padx=6)

    def admin_view_events(self):
        win = tk.Toplevel(self); win.geometry("900x700"); win.title("Event Logs")
        tx = tk.Text(win); tx.insert("1.0", "\n".join(events.get("events", []))); tx.config(state="disabled"); tx.pack(expand=True, fill="both")

    def admin_export_events(self):
        fn = os.path.join(EXPORT_DIR, f"events_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.log")
        try:
            with open(fn, "w", encoding="utf-8") as f:
                f.write("\n".join(events.get("events", [])))
            add_event(f"Admin exported events to {fn}")
            messagebox.showinfo("Exported", f"Events exported to {fn}")
        except Exception as e:
            messagebox.showerror("Error", f"Export failed: {e}")

    # --- NEW: Admin IP logs & sessions ---
    def admin_view_ip_logs(self):
        data = load_ip_logs()
        entries = data.get("entries", [])
        w = tk.Toplevel(self); w.geometry("1100x560"); w.title("Admin – IP & Location Logs")
        top = tk.Frame(w, bg="#101010"); top.pack(fill="x")
        tk.Label(top, text=f"Total entries: {len(entries)}", bg="#101010", fg="#b3ffcc", font=("Segoe UI", 12, "bold")).pack(side="left", padx=10, pady=8)
        tk.Label(top, text="Filter by username:", bg="#101010", fg="#d0ffd0").pack(side="left", padx=10)
        filt = tk.Entry(top, width=20); filt.pack(side="left", padx=6)
        def apply_filter():
            name = filt.get().strip().lower()
            fill_table([e for e in entries if name in (e.get("username","").lower())])
        tk.Button(top, text="Apply", command=apply_filter).pack(side="left", padx=6)

        cols = ("ts","username","public_ip","city","region","country","org","asn","loc","tz","local_ips","hwid","source")
        tree = ttk.Treeview(w, columns=cols, show="headings")
        widths = [130,100,120,100,100,100,180,80,120,90,180,260,90]
        for c, wid in zip(cols, widths):
            tree.heading(c, text=c)
            tree.column(c, width=wid, anchor="w")
        tree.pack(fill="both", expand=True)

        def fill_table(rows):
            tree.delete(*tree.get_children())
            for it in rows:
                tree.insert("", "end", values=(
                    it.get("ts",""),
                    it.get("username",""),
                    it.get("public_ip",""),
                    it.get("city",""),
                    it.get("region",""),
                    it.get("country",""),
                    it.get("org",""),
                    it.get("asn",""),
                    it.get("loc",""),
                    it.get("tz",""),
                    ", ".join(it.get("local_ips", [])[:4]),
                    (it.get("hwid") or "")[:64],
                    it.get("source",""),
                ))
        fill_table(entries)

    def admin_export_ip_logs(self):
        data = load_ip_logs()
        entries = data.get("entries", [])
        if not entries:
            messagebox.showinfo("Export", "No IP logs to export.")
            return
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        fn = os.path.join(EXPORT_DIR, f"iplogs_{ts}.csv")
        try:
            import csv
            with open(fn, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["ts","username","hwid","public_ip","city","region","country","org","asn","loc","tz","local_ips","source"])
                for it in entries:
                    w.writerow([
                        it.get("ts",""),
                        it.get("username",""),
                        it.get("hwid",""),
                        it.get("public_ip",""),
                        it.get("city",""),
                        it.get("region",""),
                        it.get("country",""),
                        it.get("org",""),
                        it.get("asn",""),
                        it.get("loc",""),
                        it.get("tz",""),
                        "|".join(it.get("local_ips", [])),
                        it.get("source",""),
                    ])
            add_event(f"Admin exported IP logs -> {fn}")
            messagebox.showinfo("Exported", f"IP logs exported to:\n{fn}")
        except Exception as e:
            messagebox.showerror("Export Failed", str(e))

    def admin_view_active_sessions(self):
        data = load_ip_logs()
        sessions = data.get("active_sessions", [])
        w = tk.Toplevel(self); w.geometry("900x420"); w.title("Admin – Active Sessions")
        tk.Label(w, text=f"Active sessions: {len(sessions)}", bg="#101010", fg="#b3ffcc").pack(fill="x")
        cols = ("username","login_ts","public_ip","city","country","org","local_ips")
        tree = ttk.Treeview(w, columns=cols, show="headings")
        widths = [140,140,120,120,120,200,220]
        for c, wid in zip(cols, widths):
            tree.heading(c, text=c)
            tree.column(c, width=wid, anchor="w")
        tree.pack(fill="both", expand=True)
        for s in sessions:
            snap = s.get("snapshot", {}) or {}
            tree.insert("", "end", values=(
                s.get("username",""),
                s.get("login_ts",""),
                snap.get("public_ip",""),
                snap.get("city",""),
                snap.get("country",""),
                snap.get("org",""),
                ", ".join(snap.get("local_ips", [])[:4]),
            ))
        def kick():
            sel = tree.selection()
            if not sel: 
                messagebox.showinfo("Kick","Select a row."); 
                return
            user = tree.item(sel[0])["values"][0]
            if not messagebox.askyesno("Confirm", f"Remove session record for {user}? (Does not force logout)"):
                return
            remove_active_session(user)
            w.destroy()
            self.admin_view_active_sessions()
        tk.Button(w, text="Remove Selected Session Record", command=kick).pack(pady=6)

    # Admin hotkey: Ctrl+Shift+D (password prompt)
    def admin_hotkey_shortcut(self, event=None):
        pwd = simpledialog.askstring("Admin Panel", "Enter admin hotkey password:", show="*")
        if not pwd:
            return
        if pwd != ADMIN_PANEL_PASSWORD:
            messagebox.showerror("Access Denied", "Invalid hotkey password")
            if HAS_WINSOUND:
                try: winsound.MessageBeep()
                except Exception: pass
            add_event("Admin hotkey denied")
            return
        # Unlock Admin tab
        if HAS_WINSOUND:
            try: winsound.MessageBeep()
            except Exception: pass
        add_event("Admin hotkey unlocked Admin tab")
        if "Admin" not in [self.notebook.tab(t, "text") for t in self.notebook.tabs()]:
            self.notebook.add(self.tab_admin, text="Admin")
            self.build_admin_tab()
        # switch focus to Admin
        for t in self.notebook.tabs():
            if self.notebook.tab(t, "text") == "Admin":
                self.notebook.select(t)
                break
        self.enter_admin_theme()

    # --- Settings ---
    def open_settings(self):
        w = tk.Toplevel(self); w.geometry("520x380"); w.title("Settings")
        tk.Label(w, text="Theme", font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=12, pady=(8,2))
        var = tk.StringVar(value=self.settings.get("theme", "green_matrix"))
        def apply_theme():
            t = var.get(); self.settings["theme"] = t; save_json(SETTINGS_FILE, self.settings); self.bg.set_theme(t)
        for (name, label) in [("dark_red","Dark Red"), ("green_matrix","Green Matrix"), ("cyber_blue","Cyber Blue")]:
            tk.Radiobutton(w, text=label, variable=var, value=name, command=apply_theme).pack(anchor="w", padx=20)
        tk.Button(w, text="Close", command=w.destroy).pack(pady=10)

    # --- Close cleanup ---
    def _on_close(self):
        try:
            if self.current_user:
                remove_active_session(self.current_user)
            save_json(LOGS_FILE, events)
            save_json(SETTINGS_FILE, self.settings)
        except Exception:
            pass
        self.destroy()

if __name__ == "__main__":
    app = DripWipeApp()
    app.mainloop()
