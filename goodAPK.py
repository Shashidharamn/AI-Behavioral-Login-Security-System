import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
import datetime, os, csv, random, platform
import smtplib
from email.mime.text import MIMEText
import hashlib
import re
import pandas as pd
import geocoder
import matplotlib.pyplot as plt
import joblib
from sklearn.ensemble import IsolationForest
import threading

# ── Text-to-Speech (voice alert) ──
try:
    import pyttsx3
    TTS_AVAILABLE = True
except Exception:
    TTS_AVAILABLE = False

def speak(text):
    """Speak text in background thread so UI does not freeze."""
    if not TTS_AVAILABLE:
        return
    def _run():
        try:
            engine = pyttsx3.init()
            engine.setProperty("rate", 155)
            engine.say(text)
            engine.runAndWait()
        except Exception:
            pass
    threading.Thread(target=_run, daemon=True).start()

# ── Globals ──
attempts            = 0
typing_start_time   = None
last_key_time       = None
keystroke_count     = 0
backspace_count     = 0
inter_key_delays    = []
frozen_typing_time  = None

# ── Idle Timeout Globals ──
IDLE_TIMEOUT        = 30
idle_timer_id       = None
idle_session_win    = None
idle_countdown_id   = None
logged_in_user      = None

# ── Failed Login Attempt Globals ──
MAX_FAILED_ATTEMPTS = 3
failed_attempts     = {}

# ── Mouse Behaviour Globals ──
mouse_positions     = []
mouse_tracking      = False

BASE_DIR         = os.path.dirname(os.path.abspath(__file__))
BEHAVIOR_COLUMNS = 7
HISTORY_HEADERS  = ["Date","Time","Username","Device","Location","Risk Score","Risk Level"]
BEHAVIOR_HEADERS = ["typing_time","hour","device_id","location_id","keystroke_count","backspace_count","avg_inter_key_delay"]


def get_lock_file(username):
    return os.path.join(BASE_DIR, f"{username}_lock.txt")

def is_account_locked(username):
    lf = get_lock_file(username)
    if not os.path.exists(lf):
        return False
    with open(lf, "r") as f:
        return f.read().strip().startswith("LOCKED")

def lock_account(username):
    with open(get_lock_file(username), "w") as f:
        f.write(f"LOCKED:{datetime.datetime.now().isoformat()}")

def unlock_account(username):
    lf = get_lock_file(username)
    if os.path.exists(lf):
        os.remove(lf)


def send_otp_email(receiver_email, otp, subject="Login OTP", body=None):
    sender_email = "shashidharamnshashidharamn@gmail.com"
    app_password = "yotmbclvwuwpvtso"
    text = body if body else f"Your OTP is: {otp}"
    msg = MIMEText(text)
    msg["Subject"] = subject
    msg["From"]    = sender_email
    msg["To"]      = receiver_email
    try:
        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.starttls()
        server.login(sender_email, app_password)
        server.send_message(msg)
        server.quit()
        return True
    except Exception as e:
        with open(os.path.join(BASE_DIR, "error.log"), "a", encoding="utf-8") as log:
            log.write(f"{datetime.datetime.now()} - Email error: {e}\n")
        return False

def verify_otp(user_email):
    otp = random.randint(1000, 9999)
    sent = send_otp_email(user_email, otp)
    if not sent:
        messagebox.showerror("Error", "Could not send OTP email. Check your email settings.")
        return False
    for _ in range(3):
        user_otp = simpledialog.askinteger("OTP Verification",
            f"Suspicious activity detected.\nAn OTP has been sent to your email.\n\nEnter OTP:")
        if user_otp is None:
            break
        if user_otp == otp:
            messagebox.showinfo("Verified", "OTP Verified. Login allowed.")
            return True
    messagebox.showerror("Failed", "OTP Verification Failed.")
    return False


def hash_password(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()

def is_valid_email(email):
    return bool(re.fullmatch(r"[A-Za-z0-9._%+-]+@gmail\.com", email))

def is_strong_password(password):
    if len(password) < 8 or " " in password:
        return False
    return (any(c.isalpha() for c in password) and
            any(c.isdigit() for c in password) and
            any(not c.isalnum() for c in password))

def load_users():
    users = {}
    file = os.path.join(BASE_DIR, "users.csv")
    if os.path.exists(file):
        with open(file, "r", encoding="utf-8") as f:
            reader = csv.reader(f)
            next(reader, None)
            for row in reader:
                if len(row) == 3:
                    users[row[0]] = {"password": row[1], "email": row[2]}
    return users

def ensure_empty_file(file_path):
    if not os.path.exists(file_path):
        with open(file_path, "w", newline="", encoding="utf-8"):
            pass

def signup():
    u = simpledialog.askstring("Signup", "Enter username:")
    p = simpledialog.askstring("Signup", "Enter password:")
    e = simpledialog.askstring("Signup", "Enter email (@gmail.com):")
    if not u or not p or not e:
        messagebox.showerror("Error", "All fields required"); return
    u, p, e = u.strip(), p.strip(), e.strip()
    if u == p:
        messagebox.showerror("Error", "Username and password must differ"); return
    if not is_valid_email(e):
        messagebox.showerror("Error", "Email must end with @gmail.com"); return
    if not is_strong_password(p):
        messagebox.showerror("Error",
            "Password needs 8+ chars, one letter, one digit, one special char, no spaces"); return
    users = load_users()
    if u in users:
        messagebox.showerror("Error", "Username already exists"); return
    # ── One email per account restriction ──
    for existing_user, info in users.items():
        if info["email"].lower() == e.lower():
            messagebox.showerror("Error",
                f"This email is already registered with another account.\n"
                "Each email can only be used for one account."); return
    file = os.path.join(BASE_DIR, "users.csv")
    if not os.path.exists(file):
        with open(file, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(["username", "password", "email"])
    with open(file, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow([u, hash_password(p), e])
    ensure_empty_file(get_user_data_file(u))
    messagebox.showinfo("Success", f"Account '{u}' created successfully!")


def get_user_data_file(u):
    return os.path.join(BASE_DIR, f"{u}_data.csv")

def get_user_model_file(u):
    return os.path.join(BASE_DIR, f"{u}_model.pkl")

def get_history_file():
    return os.path.join(BASE_DIR, "login_history.csv")

def ensure_history_headers():
    history_file = get_history_file()
    if not os.path.exists(history_file):
        with open(history_file, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(HISTORY_HEADERS)
    else:
        with open(history_file, "r", encoding="utf-8") as f:
            first_line = f.readline().strip()
        if first_line != ",".join(HISTORY_HEADERS):
            with open(history_file, "r", encoding="utf-8") as f:
                existing = f.read()
            with open(history_file, "w", newline="", encoding="utf-8") as f:
                f.write(",".join(HISTORY_HEADERS) + "\n")
                f.write(existing)

def load_behavior_data(file_path):
    try:
        if not os.path.exists(file_path) or os.path.getsize(file_path) == 0:
            return pd.DataFrame()
        data = pd.read_csv(file_path, header=None, encoding="utf-8")
        if data.empty:
            return pd.DataFrame()
        while data.shape[1] < BEHAVIOR_COLUMNS:
            data[data.shape[1]] = 0
        data = data.iloc[:, :BEHAVIOR_COLUMNS].fillna(0)
        data = data.apply(pd.to_numeric, errors="coerce").fillna(0)
        data = data[(data != 0).any(axis=1)]
        return data
    except Exception:
        return pd.DataFrame()


# flag — when True, refresh_keystroke_time will not overwrite labels
display_locked = False

def update_keystroke_labels():
    global typing_start_time, keystroke_count, backspace_count, inter_key_delays, frozen_typing_time
    if display_locked:
        return
    if frozen_typing_time is not None:
        elapsed = frozen_typing_time
    elif typing_start_time is not None:
        elapsed = (datetime.datetime.now() - typing_start_time).total_seconds()
    else:
        elapsed = 0
    avg_delay = sum(inter_key_delays) / len(inter_key_delays) if inter_key_delays else 0
    typing_time_label.config(text=f"⏱ Typing Time: {elapsed:.2f} sec")
    keystroke_label.config(
        text=f"⌨  Keys: {keystroke_count}   |   Backspaces: {backspace_count}   |   Avg Delay: {avg_delay:.2f} sec")

def refresh_keystroke_time():
    update_keystroke_labels()
    root.after(200, refresh_keystroke_time)

def reset_keystroke_tracking(clear_labels=False):
    global typing_start_time, last_key_time, keystroke_count, backspace_count, inter_key_delays, frozen_typing_time
    typing_start_time  = None
    last_key_time      = None
    keystroke_count    = 0
    backspace_count    = 0
    inter_key_delays   = []
    frozen_typing_time = None
    if clear_labels:
        typing_time_label.config(text="⏱ Typing Time: -")
        keystroke_label.config(text="⌨  Keys: -   |   Backspaces: -   |   Avg Delay: -")

def track_keystrokes(event):
    global typing_start_time, last_key_time, keystroke_count, backspace_count, inter_key_delays, frozen_typing_time
    if display_locked:
        return
    ignored = {"Shift_L","Shift_R","Control_L","Control_R","Alt_L","Alt_R",
               "Caps_Lock","Tab","Escape","Left","Right","Up","Down",
               "Home","End","Prior","Next","Insert"}
    if event.keysym in ignored:
        return
    now = datetime.datetime.now()
    if typing_start_time is None:
        typing_start_time  = now
        last_key_time      = None
        keystroke_count    = 0
        backspace_count    = 0
        inter_key_delays   = []
        frozen_typing_time = None
    if last_key_time is not None:
        inter_key_delays.append((now - last_key_time).total_seconds())
    last_key_time = now
    keystroke_count += 1
    if event.keysym == "BackSpace":
        backspace_count += 1
    update_keystroke_labels()

def start_typing(event):
    track_keystrokes(event)


def recover_account():
    u = simpledialog.askstring("Account Recovery", "Enter your username:")
    if not u:
        return
    u = u.strip()
    users = load_users()
    if u not in users:
        messagebox.showerror("Error", "Username not found."); return
    if not is_account_locked(u):
        messagebox.showinfo("Info", f"Account '{u}' is not locked."); return

    user_email = users[u]["email"]
    otp = random.randint(100000, 999999)
    body = (
        f"Your account '{u}' has been locked due to multiple suspicious login attempts.\n\n"
        f"Recovery OTP: {otp}\n\n"
        "Enter this OTP to unlock your account.\n"
        "If this was not you, please change your password immediately."
    )
    sent = send_otp_email(user_email, otp,
                          subject="Account Recovery OTP — AI Login System",
                          body=body)
    if not sent:
        messagebox.showerror("Error",
            "Could not send recovery email.\nCheck email settings in code."); return

    for attempt in range(3):
        entered = simpledialog.askinteger("Recovery OTP",
            f"A 6-digit recovery OTP has been sent to:\n{user_email}\n\nEnter OTP ({3-attempt} attempts left):")
        if entered is None:
            break
        if entered == otp:
            unlock_account(u)
            locked_label.config(text="")
            messagebox.showinfo("Account Unlocked",
                f"Account '{u}' has been successfully unlocked!\n\nYou can now login normally.")
            return

    messagebox.showerror("Recovery Failed",
        "Incorrect OTP entered too many times.\nPlease contact the system administrator.")


def show_typing_graph(username):
    if not username:
        messagebox.showerror("Error", "Enter your username in the login box first.")
        return
    file = get_user_data_file(username)
    data = load_behavior_data(file)
    if data.empty:
        fig, ax = plt.subplots(figsize=(7, 4))
        ax.text(0.5, 0.5,
            f"No behavior data for '{username}' yet.\n\n"
            "Data is saved after each successful login.\n"
            "  Low risk   → saved automatically\n"
            "  Medium risk → saved after OTP verified\n"
            "  High risk  → blocked, nothing saved",
            ha="center", va="center", fontsize=11,
            bbox=dict(boxstyle="round,pad=0.6", facecolor="#f0f4ff", edgecolor="#aac"))
        ax.axis("off")
        ax.set_title(f"Typing Pattern — {username}", fontsize=13, fontweight="bold")
        plt.tight_layout(); plt.show(); return

    x = list(range(1, len(data) + 1))
    fig, axes = plt.subplots(3, 1, figsize=(8, 9), sharex=True)
    fig.suptitle(f"Typing Behavior Analysis — {username}", fontsize=14, fontweight="bold")
    axes[0].plot(x, data[0], marker="o", color="steelblue", linewidth=1.8)
    axes[0].set_ylabel("Typing Time (sec)"); axes[0].set_title("Typing Speed"); axes[0].grid(True, alpha=0.4)
    axes[1].plot(x, data[4], marker="s", color="darkorange", linewidth=1.8)
    axes[1].set_ylabel("Keystroke Count"); axes[1].set_title("Keystroke Count"); axes[1].grid(True, alpha=0.4)
    axes[2].plot(x, data[6], marker="^", color="green", linewidth=1.8)
    axes[2].set_ylabel("Avg Delay (sec)"); axes[2].set_xlabel("Login Attempt #")
    axes[2].set_title("Avg Inter-Key Delay"); axes[2].grid(True, alpha=0.4)
    plt.tight_layout(); plt.show()

def show_security_graph():
    file = get_history_file()
    if not os.path.exists(file):
        messagebox.showinfo("Info", "No security history yet."); return
    try:
        data = pd.read_csv(file, encoding="utf-8")
        if data.empty:
            messagebox.showinfo("Info", "No security history yet."); return
        low    = (data["Risk Level"] == "Low").sum()
        medium = (data["Risk Level"] == "Medium").sum()
        high   = (data["Risk Level"] == "High").sum()
        fig, axes = plt.subplots(1, 2, figsize=(10, 5))
        fig.suptitle("Security Analysis", fontsize=14, fontweight="bold")
        bars = axes[0].bar(["Low","Medium","High"], [low,medium,high],
                           color=["green","orange","red"], edgecolor="black", linewidth=0.7)
        axes[0].set_ylabel("Login Count"); axes[0].set_title("Risk Level Distribution")
        for bar, val in zip(bars, [low,medium,high]):
            if val > 0:
                axes[0].text(bar.get_x()+bar.get_width()/2, bar.get_height()+0.1,
                             str(val), ha="center", fontsize=11)
        non_zero = [(s,l,c) for s,l,c in zip([low,medium,high],
                    ["Low","Medium","High"],["green","orange","red"]) if s > 0]
        if non_zero:
            s_, l_, c_ = zip(*non_zero)
            axes[1].pie(s_, labels=l_, colors=c_, autopct="%1.1f%%", startangle=140)
        axes[1].set_title("Risk Level Share")
        plt.tight_layout(); plt.show()
    except Exception as e:
        messagebox.showerror("Error", f"Could not load data:\n{e}")

def show_dashboard():
    ensure_history_headers()
    history_file = get_history_file()
    win = tk.Toplevel()
    win.title("Admin Dashboard — Login History")
    win.geometry("860x480")
    tk.Label(win, text="Login History", font=("Arial", 14, "bold")).pack(pady=(12,4))
    try:
        data = pd.read_csv(history_file, encoding="utf-8")
    except Exception:
        data = pd.DataFrame()
    if data.empty:
        tk.Label(win, text="No login history yet.", font=("Arial",12), fg="gray").pack(expand=True); return
    total  = len(data)
    low    = (data["Risk Level"] == "Low").sum()
    medium = (data["Risk Level"] == "Medium").sum()
    high   = (data["Risk Level"] == "High").sum()
    summary = tk.Frame(win, bd=1, relief="groove", padx=10, pady=6)
    summary.pack(fill="x", padx=12, pady=4)
    tk.Label(summary, text=f"Total: {total}",      font=("Arial",10)).pack(side="left", padx=10)
    tk.Label(summary, text=f"Low: {low}",    fg="green",  font=("Arial",10,"bold")).pack(side="left", padx=10)
    tk.Label(summary, text=f"Medium: {medium}", fg="orange",font=("Arial",10,"bold")).pack(side="left", padx=10)
    tk.Label(summary, text=f"High: {high}",  fg="red",    font=("Arial",10,"bold")).pack(side="left", padx=10)
    frame = tk.Frame(win)
    frame.pack(fill="both", expand=True, padx=12, pady=6)
    scroll_y = tk.Scrollbar(frame, orient="vertical")
    scroll_x = tk.Scrollbar(frame, orient="horizontal")
    cols = list(data.columns)
    tree = ttk.Treeview(frame, columns=cols, show="headings",
                        yscrollcommand=scroll_y.set, xscrollcommand=scroll_x.set)
    scroll_y.config(command=tree.yview); scroll_x.config(command=tree.xview)
    scroll_y.pack(side="right", fill="y"); scroll_x.pack(side="bottom", fill="x")
    tree.pack(fill="both", expand=True)
    col_widths = {"Date":90,"Time":70,"Username":110,"Device":80,
                  "Location":110,"Risk Score":90,"Risk Level":90}
    for col in cols:
        tree.heading(col, text=col)
        tree.column(col, width=col_widths.get(col,100), anchor="center")
    tree.tag_configure("Low",    background="#e8f5e9")
    tree.tag_configure("Medium", background="#fff3e0")
    tree.tag_configure("High",   background="#ffebee")
    for _, row in data.iterrows():
        level = str(row.get("Risk Level",""))
        tree.insert("","end", values=list(row), tags=(level,))
    btn_frame = tk.Frame(win)
    btn_frame.pack(pady=8)
    def export_csv():
        import shutil
        dest = os.path.join(BASE_DIR, f"login_history_export_{datetime.date.today()}.csv")
        shutil.copy(history_file, dest)
        messagebox.showinfo("Exported", f"Saved to:\n{dest}")
    def refresh_dashboard():
        win.destroy(); show_dashboard()
    tk.Button(btn_frame, text="Refresh",    command=refresh_dashboard,
              bg="#2E7D32", fg="white", padx=10, pady=4).pack(side="left", padx=8)
    tk.Button(btn_frame, text="Export CSV", command=export_csv,
              bg="#1565C0", fg="white", padx=10, pady=4).pack(side="left", padx=8)


def get_wifi_name():
    try:
        if platform.system() == "Windows":
            import subprocess
            result = subprocess.check_output(
                ["netsh", "wlan", "show", "interfaces"],
                encoding="utf-8", errors="ignore")
            for line in result.splitlines():
                if "SSID" in line and "BSSID" not in line:
                    ssid = line.split(":", 1)[-1].strip()
                    if ssid:
                        return f"WiFi:{ssid}"
        elif platform.system() == "Linux":
            import subprocess
            result = subprocess.check_output(
                ["iwgetid", "-r"],
                encoding="utf-8", errors="ignore").strip()
            if result:
                return f"WiFi:{result}"
    except Exception:
        pass
    return None

def get_location():
    import urllib.request, json
    try:
        url = "http://ip-api.com/json/?fields=status,city,regionName,country,query"
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = json.loads(resp.read().decode())
        if data.get("status") == "success":
            city = data.get("city", "").strip()
            city = city.encode("ascii", errors="ignore").decode("ascii").strip()
            if city:
                return city
    except Exception:
        pass
    try:
        g = geocoder.ip("me")
        if g.city:
            city = g.city.encode("ascii", errors="ignore").decode("ascii").strip()
            if city:
                return city
    except Exception:
        pass
    wifi = get_wifi_name()
    if wifi:
        return wifi
    return "Unknown"


def login():
    global attempts, typing_start_time, keystroke_count, backspace_count, inter_key_delays, last_key_time, frozen_typing_time, display_locked

    u = username_entry.get().strip()
    p = password_entry.get().strip()
    users = load_users()

    typing_time         = (datetime.datetime.now() - typing_start_time).total_seconds() if typing_start_time else 0
    avg_inter_key_delay = sum(inter_key_delays) / len(inter_key_delays) if inter_key_delays else 0

    frozen_typing_time = typing_time
    typing_start_time  = None
    last_key_time      = None
    update_keystroke_labels()
    root.update_idletasks()

    # ── Empty fields check ──
    if not u and not p:
        messagebox.showwarning("Missing Credentials", "Please enter both username and password.")
        reset_keystroke_tracking(clear_labels=True)
        return
    if not u:
        messagebox.showwarning("Missing Username", "Please enter your username.")
        reset_keystroke_tracking(clear_labels=True)
        return
    if not p:
        messagebox.showwarning("Missing Password", "Please enter your password.")
        reset_keystroke_tracking(clear_labels=True)
        return

    if u not in users or users[u]["password"] != hash_password(p):
        count = increment_failed_attempts(u if u else "__unknown__")
        remaining = MAX_FAILED_ATTEMPTS - count
        if remaining <= 0:
            lock_account(u if u in users else "__unknown__")
            speak("Too many failed attempts. Account has been locked.")
            messagebox.showerror("Account Locked",
                f"Too many failed login attempts!\nAccount '{u}' has been locked.\n\nUse 'Recover Account' to unlock.")
            failed_label.config(text=f"❌ Account LOCKED after {MAX_FAILED_ATTEMPTS} failed attempts", fg="red")
        else:
            speak(f"Invalid credentials. {remaining} attempts remaining.")
            messagebox.showerror("Error",
                f"Invalid username or password.\n⚠ {remaining} attempt(s) remaining before lockout.")
        reset_keystroke_tracking(clear_labels=True)
        return

    if is_account_locked(u):
        locked_label.config(
            text=f"⚠ Account '{u}' is LOCKED due to too many suspicious attempts.\n"
                 "Click 'Recover Account' below to unlock via email OTP.",
            fg="red")
        speak(f"Account {u} is locked. Please use account recovery.")
        messagebox.showerror("Account Locked",
            f"Your account '{u}' has been locked\ndue to multiple high-risk login attempts.\n\n"
            "Click 'Recover Account' to unlock via email OTP.")
        reset_keystroke_tracking(clear_labels=True)
        return

    user_email  = users[u]["email"]
    now         = datetime.datetime.now()
    hour        = now.hour
    device      = platform.system()
    device_id   = {"Windows":1,"Linux":2}.get(device, 3)

    location    = get_location()
    location_id = abs(hash(location)) % 100

    data_file    = get_user_data_file(u)
    model_file   = get_user_model_file(u)
    ensure_history_headers()
    history_file = get_history_file()

    anomaly    = 0
    reasons    = []
    risk_score = 0

    ensure_empty_file(data_file)
    data        = load_behavior_data(data_file)
    has_history = not data.empty

    if has_history:
        historical_delay = data[6].mean()
        historical_bp    = data[5].mean()
        if historical_delay > 0.05 and abs(avg_inter_key_delay - historical_delay) > 1.0:
            anomaly += 1
            reasons.append("Keystroke rhythm unusual")
        if historical_bp > 0 and abs(backspace_count - historical_bp) > 3:
            anomaly += 1
            reasons.append("Backspace pattern unusual")

    if hour < 6 or hour >= 23:
        anomaly += 1
        reasons.append(f"Unusual login hour ({hour}:00)")

    if len(data) >= 5:
        if not os.path.exists(model_file):
            model = IsolationForest(contamination=0.2, random_state=42)
            model.fit(data); joblib.dump(model, model_file)
        else:
            if os.path.getmtime(data_file) > os.path.getmtime(model_file):
                model = IsolationForest(contamination=0.2, random_state=42)
                model.fit(data); joblib.dump(model, model_file)

    if os.path.exists(model_file):
        model  = joblib.load(model_file)
        sample = [[typing_time, hour, device_id, location_id,
                   keystroke_count, backspace_count, avg_inter_key_delay]]
        pred   = model.predict(sample)
        score  = model.decision_function(sample)
        ai_risk    = round(max(0, min(100, (1 - score[0]) * 100)), 2)
        risk_score = ai_risk
        if pred[0] == -1:
            anomaly += 1; reasons.append("AI detected anomaly")

    if has_history and abs(typing_time - data[0].mean()) > 5:
        anomaly += 1; reasons.append("Typing speed deviation")

    try:
        hist = pd.read_csv(history_file, encoding="utf-8")
        if not hist.empty:
            last = hist[hist["Username"] == u]
            if not last.empty and last.iloc[-1]["Location"] != location:
                anomaly += 1; reasons.append(f"New location ({location})")
    except Exception:
        pass

    mouse_anomaly, mouse_desc = analyse_mouse_behaviour()
    if mouse_anomaly:
        anomaly += 1; reasons.append(mouse_desc)
    reset_mouse_tracking()

    if anomaly == 0:
        level, color = "Low", "green"
        risk_score   = min(risk_score, 30) if risk_score > 0 else 10
        status_msg   = "Normal typing pattern. All security checks passed."

    elif anomaly == 1:
        level, color = "Medium", "orange"
        risk_score   = max(31, min(max(risk_score, 50), 70))
        status_msg   = f"Suspicious activity detected: {', '.join(reasons)}. OTP verification required."

    elif anomaly <= 3:
        level, color = "High", "red"
        risk_score   = max(71, min(max(risk_score, 80), 100))
        status_msg   = f"High risk — Login blocked. Reasons: {', '.join(reasons)}"

        voice_msg = (
            "Warning! High risk login detected. "
            + " ".join(reasons)
            + ". Access has been denied."
        )
        speak(voice_msg)

        typing_time_label.config(text=f"⏱ Typing Time: {typing_time:.2f} sec")
        keystroke_label.config(
            text=f"⌨  Keys: {keystroke_count}   |   Backspaces: {backspace_count}   |   Avg Delay: {avg_inter_key_delay:.2f} sec")
        update_status_display(level, risk_score, status_msg, reasons,
                               device=device, location=location,
                               login_time=now.strftime("%d %b %Y, %I:%M %p"))

        messagebox.showerror("High Risk — Access Denied",
            f"Risk Level: HIGH ({risk_score}%)\n\n"
            f"The following {len(reasons)} factor(s) did not match your profile:\n\n"
            + "\n".join(f"  • {r}" for r in reasons)
            + "\n\nThis attempt has been blocked and recorded.")
        reset_keystroke_tracking(clear_labels=False)
        return

    else:
        level, color = "High", "red"
        risk_score   = 100
        status_msg   = f"Account LOCKED — too many suspicious factors: {', '.join(reasons)}"

        voice_msg = (
            "Critical security alert! "
            + str(len(reasons))
            + " suspicious factors detected. "
            + " ".join(reasons)
            + ". Your account has been locked. Please use account recovery."
        )
        speak(voice_msg)

        lock_account(u)

        typing_time_label.config(text=f"⏱ Typing Time: {typing_time:.2f} sec")
        keystroke_label.config(
            text=f"⌨  Keys: {keystroke_count}   |   Backspaces: {backspace_count}   |   Avg Delay: {avg_inter_key_delay:.2f} sec")
        update_status_display("High", 100, status_msg, reasons,
                               device=device, location=location,
                               login_time=now.strftime("%d %b %Y, %I:%M %p"))
        locked_label.config(
            text=f"⚠ Account '{u}' LOCKED. Click 'Recover Account' to unlock via email OTP.",
            fg="red")
        root.update_idletasks()

        messagebox.showerror("Account Locked",
            f"ACCOUNT LOCKED\n\n"
            f"{len(reasons)} suspicious factors detected:\n\n"
            + "\n".join(f"  • {r}" for r in reasons)
            + "\n\nYour account has been locked for security.\n"
            "Click 'Recover Account' to unlock via email OTP.")
        reset_keystroke_tracking(clear_labels=True)
        return

    typing_time_label.config(text=f"⏱ Typing Time: {typing_time:.2f} sec")
    keystroke_label.config(
        text=f"⌨  Keys: {keystroke_count}   |   Backspaces: {backspace_count}   |   Avg Delay: {avg_inter_key_delay:.2f} sec")
    update_status_display(level, risk_score, status_msg, reasons,
                           device=device, location=location,
                           login_time=now.strftime("%d %b %Y, %I:%M %p"))

    if level == "Medium":
        speak(f"Suspicious activity detected for user {u}. Please verify your identity with OTP.")
        if not verify_otp(user_email):
            reset_keystroke_tracking(clear_labels=False)
            return

    reset_failed_attempts(u)
    speak(f"Welcome {u}. Login successful. Risk level {level}.")

    with open(history_file, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow([
            datetime.date.today(), now.strftime("%H:%M:%S"),
            u, device, location, risk_score, level])

    with open(data_file, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow([
            typing_time, hour, device_id, location_id,
            keystroke_count, backspace_count, avg_inter_key_delay])

    # ── Freeze display values before internal reset ──
    _frozen_tt   = typing_time
    _frozen_keys = keystroke_count
    _frozen_bp   = backspace_count
    _frozen_del  = avg_inter_key_delay

    reset_keystroke_tracking(clear_labels=False)
    display_locked = True   # stop auto-refresh overwriting labels

    # ── Apply all frozen values to labels ──
    typing_time_label.config(text=f"⏱ Typing Time: {_frozen_tt:.2f} sec")
    keystroke_label.config(
        text=f"⌨  Keys: {_frozen_keys}   |   Backspaces: {_frozen_bp}   |   Avg Delay: {_frozen_del:.2f} sec")
    update_status_display(level, risk_score, status_msg, reasons,
                           device=device, location=location,
                           login_time=now.strftime("%d %b %Y, %I:%M %p"))

    open_session_window(u, level, risk_score)


def reset_idle_timer():
    global idle_timer_id, idle_countdown_id
    if idle_timer_id:
        root.after_cancel(idle_timer_id)
        idle_timer_id = None
    if idle_countdown_id:
        root.after_cancel(idle_countdown_id)
        idle_countdown_id = None
    if idle_session_win and idle_session_win.winfo_exists():
        idle_status_label.config(
            text=f"Session active. Auto-logout in {IDLE_TIMEOUT}s of inactivity.",
            fg="green")
    idle_timer_id = root.after(IDLE_TIMEOUT * 1000, trigger_auto_logout)

def start_countdown(remaining):
    global idle_countdown_id
    if not idle_session_win or not idle_session_win.winfo_exists():
        return
    if remaining <= 0:
        return
    idle_status_label.config(
        text=f"⚠ No activity detected! Auto-logout in {remaining} seconds...",
        fg="red")
    idle_countdown_id = root.after(1000, start_countdown, remaining - 1)

def trigger_auto_logout():
    global idle_session_win, logged_in_user
    speak("Session timed out due to inactivity. You have been logged out.")
    if idle_session_win and idle_session_win.winfo_exists():
        idle_session_win.destroy()
    messagebox.showwarning("Auto Logout",
        f"Session for '{logged_in_user}' has been automatically logged out\n"
        "due to 30 seconds of inactivity.\n\n"
        "Please login again.")
    logged_in_user = None
    username_entry.delete(0, tk.END)
    password_entry.delete(0, tk.END)
    reset_keystroke_tracking(clear_labels=True)

def open_session_window(username, risk_level, risk_score):
    global idle_session_win, logged_in_user, idle_status_label
    logged_in_user = username

    idle_session_win = tk.Toplevel(root)
    idle_session_win.title(f"Session — {username}")
    idle_session_win.geometry("400x280")

    tk.Label(idle_session_win,
             text=f"✅ Welcome, {username}!",
             font=("Arial", 15, "bold"), fg="green").pack(pady=18)
    tk.Label(idle_session_win,
             text="─" * 45, fg="gray").pack(pady=(0, 6))
    tk.Label(idle_session_win,
             text="🔒 Idle Timeout is Active",
             font=("Arial", 11, "bold")).pack()

    idle_status_label = tk.Label(idle_session_win,
        text=f"Session active. Auto-logout in {IDLE_TIMEOUT}s of inactivity.",
        font=("Arial", 10), fg="green", wraplength=370)
    idle_status_label.pack(pady=6)

    tk.Label(idle_session_win,
             text="Move mouse or press any key to stay logged in.",
             font=("Arial", 9), fg="gray").pack()

    def manual_logout():
        """User clicked Logout — cancel all timers then close. No auto-logout message."""
        global idle_timer_id, idle_countdown_id, logged_in_user
        if idle_timer_id:
            root.after_cancel(idle_timer_id)
            idle_timer_id = None
        if idle_countdown_id:
            root.after_cancel(idle_countdown_id)
            idle_countdown_id = None
        logged_in_user = None
        idle_session_win.destroy()

    tk.Button(idle_session_win, text="Logout",
              command=manual_logout,
              bg="#c0392b", fg="white", font=("Arial", 10, "bold"),
              padx=12, pady=4).pack(pady=14)

    idle_session_win.protocol("WM_DELETE_WINDOW", manual_logout)
    idle_session_win.bind("<KeyPress>", lambda e: reset_idle_timer())
    idle_session_win.bind("<Button>",   lambda e: reset_idle_timer())

    root.after((IDLE_TIMEOUT - 10) * 1000, lambda: start_countdown(10))
    reset_idle_timer()


def get_failed_attempts(username):
    return failed_attempts.get(username, 0)

def increment_failed_attempts(username):
    failed_attempts[username] = failed_attempts.get(username, 0) + 1
    count = failed_attempts[username]
    failed_label.config(
        text=f"❌ Failed Attempts: {count}/{MAX_FAILED_ATTEMPTS}",
        font=("Arial", 12, "bold"),
        fg="red" if count >= 2 else "orange")
    return count

def reset_failed_attempts(username):
    failed_attempts[username] = 0
    failed_label.config(text="✅ Failed Attempts: 0/3",
                        font=("Arial", 12, "bold"), fg="#2e7d32")


def forgot_password():
    u = simpledialog.askstring("Forgot Password", "Enter your username:")
    if not u:
        return
    u = u.strip()
    users = load_users()
    if u not in users:
        messagebox.showerror("Error", "Username not found."); return

    user_email = users[u]["email"]
    otp = random.randint(100000, 999999)
    body = (
        f"You requested a password reset for account '{u}'.\n\n"
        f"Your OTP is: {otp}\n\n"
        "Enter this OTP to reset your password.\n"
        "If you did not request this, please ignore this email."
    )
    sent = send_otp_email(user_email, otp,
                          subject="Password Reset OTP — AI Login System",
                          body=body)
    if not sent:
        messagebox.showerror("Error", "Could not send OTP email."); return

    for attempt in range(3):
        entered = simpledialog.askinteger("Password Reset OTP",
            f"OTP sent to: {user_email}\n\nEnter OTP ({3 - attempt} attempts left):")
        if entered is None:
            return
        if entered == otp:
            for _ in range(3):
                new_pass = simpledialog.askstring("New Password",
                    "Enter new password:\n(8+ chars, letter + digit + special char)",
                    show="*")
                if not new_pass:
                    return
                new_pass = new_pass.strip()
                if not is_strong_password(new_pass):
                    messagebox.showerror("Weak Password",
                        "Password needs 8+ chars, one letter, one digit, one special char, no spaces.")
                    continue
                if new_pass == u:
                    messagebox.showerror("Error", "Password cannot be same as username.")
                    continue
                file = os.path.join(BASE_DIR, "users.csv")
                rows = []
                with open(file, "r", encoding="utf-8") as f:
                    reader = csv.reader(f)
                    for row in reader:
                        if len(row) == 3 and row[0] == u:
                            rows.append([u, hash_password(new_pass), row[2]])
                        else:
                            rows.append(row)
                with open(file, "w", newline="", encoding="utf-8") as f:
                    csv.writer(f).writerows(rows)
                speak(f"Password for {u} has been reset successfully.")
                messagebox.showinfo("Success",
                    f"Password for '{u}' has been reset successfully!\nYou can now login with your new password.")
                return
            return

    messagebox.showerror("Failed", "Too many wrong OTP attempts. Password reset cancelled.")


def track_mouse(event):
    if display_locked:
        return
    if mouse_tracking:
        mouse_positions.append((event.x_root, event.y_root, datetime.datetime.now()))

def analyse_mouse_behaviour():
    if len(mouse_positions) < 5:
        return False, "Insufficient mouse data"

    speeds = []
    for i in range(1, len(mouse_positions)):
        x1, y1, t1 = mouse_positions[i - 1]
        x2, y2, t2 = mouse_positions[i]
        dist = ((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5
        dt   = (t2 - t1).total_seconds()
        if dt > 0:
            speeds.append(dist / dt)

    if not speeds:
        return False, "No mouse movement"

    avg_speed = sum(speeds) / len(speeds)
    mouse_label.config(text=f"🖱 Mouse Speed: {avg_speed:.1f} px/s")

    if avg_speed > 1500:
        return True, f"Mouse speed abnormally fast ({avg_speed:.0f} px/s — possible bot)"
    if avg_speed < 10 and len(mouse_positions) > 10:
        return True, f"Almost no mouse movement detected (possible automation)"
    return False, f"Mouse behaviour normal ({avg_speed:.1f} px/s)"

def reset_mouse_tracking():
    global mouse_positions, mouse_tracking
    mouse_positions = []
    mouse_tracking  = True


# ════════════════════════════════════════
#  UI
# ════════════════════════════════════════
root = tk.Tk()
root.title("AI Behavioral Biometric Login System")
root.geometry("520x1020")
root.resizable(True, True)

BG        = "#f4f6f9"
HDR_BG    = "#1a237e"
HDR_FG    = "#ffffff"
CARD_BG   = "#ffffff"
BTN_GREEN = "#2E7D32"
BTN_BLUE  = "#1565C0"
BTN_ORANGE= "#E65100"
BTN_GRAY  = "#546e7a"
FONT_MAIN = ("Arial", 10)
FONT_BOLD = ("Arial", 10, "bold")
FONT_LBL  = ("Arial", 9)

root.configure(bg=BG)

def section_header(parent, text):
    f = tk.Frame(parent, bg=HDR_BG)
    f.pack(fill="x", padx=14, pady=(10, 2))
    tk.Label(f, text=text, bg=HDR_BG, fg=HDR_FG,
             font=("Arial", 9, "bold"), anchor="w").pack(padx=8, pady=3)

def card(parent):
    f = tk.Frame(parent, bg=CARD_BG, bd=1, relief="groove")
    f.pack(fill="x", padx=14, pady=2)
    return f

def make_btn(parent, text, cmd, bg, width=18):
    return tk.Button(parent, text=text, command=cmd,
                     bg=bg, fg="white", font=FONT_BOLD,
                     relief="flat", cursor="hand2",
                     padx=6, pady=4, width=width)

# ── TITLE ──
title_frame = tk.Frame(root, bg=HDR_BG)
title_frame.pack(fill="x")
tk.Label(title_frame, text="🔐  AI Login System",
         bg=HDR_BG, fg="white",
         font=("Arial", 15, "bold")).pack(pady=(10, 2))
tk.Label(title_frame, text="Behavioral Biometric Authentication",
         bg=HDR_BG, fg="#90caf9",
         font=("Arial", 9)).pack(pady=(0, 10))

# ── SECTION 1: LOGIN ──
section_header(root, "  USER AUTHENTICATION")
auth_card = card(root)

tk.Label(auth_card, text="Username", bg=CARD_BG, font=FONT_LBL, anchor="w").pack(fill="x", padx=12, pady=(8,0))
username_entry = tk.Entry(auth_card, font=FONT_MAIN, relief="solid", bd=1)
username_entry.pack(fill="x", padx=12, pady=(2,6), ipady=4)
username_entry.bind("<KeyPress>", start_typing)

tk.Label(auth_card, text="Password", bg=CARD_BG, font=FONT_LBL, anchor="w").pack(fill="x", padx=12)
password_entry = tk.Entry(auth_card, show="*", font=FONT_MAIN, relief="solid", bd=1)
password_entry.pack(fill="x", padx=12, pady=(2,8), ipady=4)
password_entry.bind("<KeyPress>", start_typing)

btn_row1 = tk.Frame(auth_card, bg=CARD_BG)
btn_row1.pack(pady=(0,6))
make_btn(btn_row1, "Login",  login,  BTN_GREEN, width=14).pack(side="left", padx=6)
make_btn(btn_row1, "Signup", signup, BTN_BLUE,  width=14).pack(side="left", padx=6)

make_btn(auth_card, "Forgot Password", forgot_password, BTN_GRAY, width=20).pack(pady=(0,10))

# ════════════════════════════════════════
# ── SECTION 2: SECURITY ACTIONS (GLOWING) ──
# ════════════════════════════════════════

# Animated section header — pulses between dark red and bright red
sec_hdr_outer = tk.Frame(root, bg="#b71c1c", padx=2, pady=2)
sec_hdr_outer.pack(fill="x", padx=14, pady=(10, 0))

sec_hdr_inner = tk.Frame(sec_hdr_outer, bg="#b71c1c")
sec_hdr_inner.pack(fill="x")

sec_hdr_icon = tk.Label(sec_hdr_inner, text="🛡  SECURITY ACTIONS",
                         bg="#b71c1c", fg="#ffffff",
                         font=("Arial", 9, "bold"), anchor="center")
sec_hdr_icon.pack(side="left", padx=8, pady=4, fill="x", expand=True)

sec_hdr_badge = tk.Label(sec_hdr_inner, text="● LIVE",
                          bg="#b71c1c", fg="#ff8a80",
                          font=("Arial", 8, "bold"))
sec_hdr_badge.pack(side="right", padx=8)

# Glowing card with animated border colour
sec_card = tk.Frame(root, bg="#fff5f5", bd=0,
                    highlightbackground="#ff1744",
                    highlightthickness=3)
sec_card.pack(fill="x", padx=14, pady=(0, 2))

# Warning strip inside card
warn_strip = tk.Frame(sec_card, bg="#ffebee", pady=4)
warn_strip.pack(fill="x", padx=0, pady=(0, 0))
tk.Label(warn_strip,
         text="⚠  Locked out? Use Recovery to regain access via Email OTP",
         bg="#ffebee", fg="#c62828",
         font=("Arial", 8, "italic")).pack()

# Button row
btn_row2 = tk.Frame(sec_card, bg="#fff5f5")
btn_row2.pack(pady=(8, 10))

recover_btn = tk.Button(btn_row2,
    text="🔓  Recover Account",
    command=recover_account,
    bg="#d50000", fg="white",
    font=("Arial", 11, "bold"),
    relief="flat", cursor="hand2",
    padx=20, pady=8, width=22,
    activebackground="#b71c1c",
    activeforeground="white",
    bd=0)
recover_btn.pack()

# Subtle hint text below button
tk.Label(sec_card,
         text="Unlocks accounts locked due to suspicious activity",
         bg="#fff5f5", fg="#e57373",
         font=("Arial", 8)).pack(pady=(0, 8))

# ── Animation state ──
_anim_step = [0]

# Colour sequences
_hdr_colors   = ["#b71c1c", "#c62828", "#d32f2f", "#e53935",
                  "#ef5350", "#e53935", "#d32f2f", "#c62828"]
_btn_colors   = ["#d50000", "#e53935", "#f44336", "#ff1744",
                  "#f44336", "#e53935", "#d50000", "#c62828"]
_border_colors= ["#ff1744", "#ff5252", "#ff867c", "#ff5252",
                  "#ff1744", "#e53935", "#c62828", "#e53935"]
_badge_texts  = ["● LIVE", "◉ LIVE", "● LIVE", "◉ LIVE",
                  "● LIVE", "◉ LIVE", "● LIVE", "◉ LIVE"]
_badge_colors = ["#ff8a80", "#ff5252", "#ff1744", "#ff5252",
                  "#ff8a80", "#ff5252", "#ff1744", "#ff5252"]

def _animate_security():
    try:
        i = _anim_step[0] % len(_hdr_colors)

        # Header pulse
        c = _hdr_colors[i]
        sec_hdr_outer.config(bg=c)
        sec_hdr_inner.config(bg=c)
        sec_hdr_icon.config(bg=c)
        sec_hdr_badge.config(bg=c,
                              fg=_badge_colors[i],
                              text=_badge_texts[i])

        # Button colour cycle
        recover_btn.config(bg=_btn_colors[i])

        # Border glow cycle
        sec_card.config(highlightbackground=_border_colors[i])

        _anim_step[0] += 1
    except Exception:
        return
    root.after(350, _animate_security)

_animate_security()

# ── SECTION 3: ANALYTICS — dark teal header (distinct from navy blue) ──
ana_hdr = tk.Frame(root, bg="#00695c")
ana_hdr.pack(fill="x", padx=14, pady=(10, 2))
tk.Label(ana_hdr, text="  📈  ANALYTICS & DASHBOARD",
         bg="#00695c", fg="#ffffff",
         font=("Arial", 9, "bold"), anchor="w").pack(padx=8, pady=3)
ana_card = card(root)

btn_row3 = tk.Frame(ana_card, bg=CARD_BG)
btn_row3.pack(pady=5)
make_btn(btn_row3, "Typing Graph",      lambda: show_typing_graph(username_entry.get()), BTN_BLUE, width=13).pack(side="left", padx=4)
make_btn(btn_row3, "Security Analysis", show_security_graph, BTN_BLUE, width=15).pack(side="left", padx=4)
make_btn(btn_row3, "Dashboard",         show_dashboard, BTN_GRAY, width=11).pack(side="left", padx=4)

# ── SECTION 4: SECURITY STATUS ──
# Teal/green themed header — distinct from the blue analytics header
sec_status_hdr = tk.Frame(root, bg="#004d40")
sec_status_hdr.pack(fill="x", padx=14, pady=(10, 2))
sec_status_hdr_row = tk.Frame(sec_status_hdr, bg="#004d40")
sec_status_hdr_row.pack(fill="x")
tk.Label(sec_status_hdr_row, text="  📊  LIVE SECURITY STATUS",
         bg="#004d40", fg="#ffffff",
         font=("Arial", 9, "bold"), anchor="w").pack(side="left", padx=8, pady=4)

# ── REFRESH BUTTON in the status header ──
def full_reset():
    """Reset all live metrics to zero/start state — ready for next user."""
    global typing_start_time, last_key_time, keystroke_count, backspace_count
    global inter_key_delays, frozen_typing_time, mouse_positions, mouse_tracking
    global display_locked
    display_locked = False   # allow auto-refresh again
    # Clear keystroke state
    typing_start_time  = None
    last_key_time      = None
    keystroke_count    = 0
    backspace_count    = 0
    inter_key_delays   = []
    frozen_typing_time = None
    # Clear mouse state
    mouse_positions    = []
    mouse_tracking     = True
    # Clear entry fields
    username_entry.delete(0, tk.END)
    password_entry.delete(0, tk.END)
    # Reset all status labels to initial state
    typing_time_label.config(text="⏱ Typing Time: -",       fg="#00695c")
    keystroke_label.config( text="⌨  Keys: -   |   Backspaces: -   |   Avg Delay: -", fg="#4527a0")
    failed_label.config(    text="❌ Failed Attempts: 0/3",  fg="#2e7d32",
                            font=("Arial", 12, "bold"))
    mouse_label.config(     text="🖱 Mouse Speed: -",        fg="#1565C0")
    risk_label.config(      text="Risk Level: N/A",          fg="#9e9e9e")
    reason_label.config(    text="—",                        fg="#757575")
    locked_label.config(    text="")
    device_label.config(    text="💻 Device: -",             fg="#37474f")
    location_label.config(  text="📍 Location: -",           fg="#37474f")
    login_time_label.config(text="🕐 Login Time: -",         fg="#37474f")
    status_card.config(     highlightbackground="#004d40")
    # Clear reason pills
    for w in reason_pills_frame.winfo_children():
        w.destroy()
    # Reset risk label
    risk_label.config(text="🔘  Risk Level: N/A", fg="#9e9e9e")

tk.Button(sec_status_hdr_row,
          text="🔄 Refresh",
          command=full_reset,
          bg="#00796b", fg="white",
          font=("Arial", 9, "bold"),
          relief="flat", cursor="hand2",
          padx=10, pady=2,
          activebackground="#004d40",
          activeforeground="white").pack(side="right", padx=8, pady=4)

status_card = tk.Frame(root, bg=CARD_BG, bd=0,
                        highlightbackground="#1565C0",
                        highlightthickness=2)
status_card.pack(fill="x", padx=14, pady=2)

# Row 1: Failed attempts (green initially) + Mouse
status_row1 = tk.Frame(status_card, bg=CARD_BG)
status_row1.pack(fill="x", padx=12, pady=(7, 0))

failed_label = tk.Label(status_row1, text="❌ Failed Attempts: 0/3",
                          font=("Arial", 12, "bold"), bg=CARD_BG, fg="#2e7d32")
failed_label.pack(side="left")

mouse_label = tk.Label(status_row1, text="🖱 Mouse Speed: -",
                         font=("Arial", 12, "bold"), bg=CARD_BG, fg="#1565C0")
mouse_label.pack(side="right")

# Typing time in teal
typing_time_label = tk.Label(status_card, text="⏱ Typing Time: -",
                               font=("Arial", 12, "bold"), bg=CARD_BG,
                               fg="#00695c", anchor="w")
typing_time_label.pack(fill="x", padx=12, pady=(5, 0))

# Keystroke info in purple
keystroke_label = tk.Label(status_card,
                             text="⌨  Keys: -   |   Backspaces: -   |   Avg Delay: -",
                             font=("Arial", 12, "bold"), bg=CARD_BG, fg="#4527a0",
                             wraplength=440, anchor="w")
keystroke_label.pack(fill="x", padx=12, pady=(4, 4))

# Device / Location / Login Time row
info_row = tk.Frame(status_card, bg=CARD_BG)
info_row.pack(fill="x", padx=12, pady=(2, 4))

device_label = tk.Label(info_row, text="💻 Device: -",
                         font=("Arial", 11, "bold"), bg=CARD_BG, fg="#37474f", anchor="w")
device_label.pack(side="left")

location_label = tk.Label(info_row, text="📍 Location: -",
                            font=("Arial", 11, "bold"), bg=CARD_BG, fg="#37474f", anchor="center")
location_label.pack(side="left", padx=(16, 0))

login_time_label = tk.Label(status_card, text="🕐 Login Time: -",
                              font=("Arial", 11, "bold"), bg=CARD_BG, fg="#37474f", anchor="w")
login_time_label.pack(fill="x", padx=12, pady=(0, 4))

# Coloured divider
tk.Frame(status_card, bg="#c5cae9", height=2).pack(fill="x", padx=12, pady=(2, 6))

# Risk level — big, bold, colour set dynamically
risk_label = tk.Label(status_card, text="🔘  Risk Level: N/A",
                       font=("Arial", 14, "bold"), bg=CARD_BG, fg="#9e9e9e")
risk_label.pack(fill="x", padx=12, pady=(4, 2))

# Reason summary line (coloured)
reason_label = tk.Label(status_card, text="—",
                          font=("Arial", 10, "bold"), bg=CARD_BG, fg="#757575",
                          wraplength=460, justify="left", anchor="w")
reason_label.pack(fill="x", padx=12, pady=(0, 4))

# Pills frame — individual reason badges
reason_pills_frame = tk.Frame(status_card, bg=CARD_BG)
reason_pills_frame.pack(fill="x", padx=12, pady=(0, 6))

def show_reason_pills(reasons, level):
    for w in reason_pills_frame.winfo_children():
        w.destroy()
    if not reasons:
        return
    pill_styles = {
        "Low":    ("#e8f5e9", "#2e7d32", "#a5d6a7"),
        "Medium": ("#fff3e0", "#e65100", "#ffcc80"),
        "High":   ("#ffebee", "#c62828", "#ef9a9a"),
    }
    bg_c, fg_c, bd_c = pill_styles.get(level, ("#f5f5f5", "#333", "#bdbdbd"))
    wrap = tk.Frame(reason_pills_frame, bg=CARD_BG)
    wrap.pack(fill="x")
    for r in reasons:
        pill = tk.Label(wrap,
                        text=f"  ⚑ {r}  ",
                        bg=bg_c, fg=fg_c,
                        font=("Arial", 9, "bold"),
                        relief="flat",
                        highlightbackground=bd_c,
                        highlightthickness=1,
                        padx=4, pady=3)
        pill.pack(side="left", padx=3, pady=2)

locked_label = tk.Label(status_card, text="",
                          font=("Arial", 10, "bold"), bg=CARD_BG, fg="red",
                          wraplength=460, justify="left")
locked_label.pack(fill="x", padx=12, pady=(0, 6))

def update_risk_bar(score, color):
    pass  # kept for compatibility

def update_status_display(level, risk_score, status_msg, reasons_list,
                           device="-", location="-", login_time="-"):
    color_map  = {"Low": "#2e7d32", "Medium": "#e65100", "High": "#c62828"}
    border_map = {"Low": "#43a047", "Medium": "#fb8c00", "High": "#e53935"}
    icons      = {"Low": "🟢", "Medium": "🟡", "High": "🔴"}
    color  = color_map.get(level, "#9e9e9e")
    icon   = icons.get(level, "🔘")
    risk_label.config(text=f"{icon}  Risk Level: {level}   ({risk_score}%)", fg=color)
    reason_label.config(text=status_msg, fg=color)
    show_reason_pills(reasons_list, level)
    status_card.config(highlightbackground=border_map.get(level, "#004d40"))
    os_icons = {"Windows": "🪟", "Linux": "🐧", "Darwin": "🍎"}
    os_icon  = os_icons.get(device, "💻")
    device_label.config(text=f"{os_icon} {device}")
    location_label.config(text=f"📍 {location}")
    login_time_label.config(text=f"🕐 {login_time}")
    root.update_idletasks()

refresh_keystroke_time()
reset_mouse_tracking()
root.bind("<Motion>", track_mouse)

root.mainloop()
