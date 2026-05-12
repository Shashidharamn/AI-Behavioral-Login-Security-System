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

attempts = 0
typing_start_time = None
last_key_time = None
keystroke_count = 0
backspace_count = 0
inter_key_delays = []
frozen_typing_time = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BEHAVIOR_COLUMNS = 7  # typing_time, hour, device_id, location_id, keystroke_count, backspace_count, avg_inter_key_delay

HISTORY_HEADERS = ["Date", "Time", "Username", "Device", "Location", "Risk Score", "Risk Level"]
BEHAVIOR_HEADERS = ["typing_time", "hour", "device_id", "location_id", "keystroke_count", "backspace_count", "avg_inter_key_delay"]


# ---------------- EMAIL OTP ---------------- #

def send_otp_email(receiver_email, otp):
    sender_email = "shashidharamnshashidharamn@gmail.com"
    app_password = "lcuhxkoyuhevqojt"

    msg = MIMEText(f"Your OTP is: {otp}")
    msg["Subject"] = "Login OTP"
    msg["From"] = sender_email
    msg["To"] = receiver_email

    try:
        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.starttls()
        server.login(sender_email, app_password)
        server.send_message(msg)
        server.quit()
        return True
    except Exception as e:
        # Do NOT print OTP to console — log to file only
        with open(os.path.join(BASE_DIR, "error.log"), "a") as log:
            log.write(f"{datetime.datetime.now()} - Email error: {e}\n")
        return False


def verify_otp(user_email):
    otp = random.randint(1000, 9999)
    sent = send_otp_email(user_email, otp)

    if not sent:
        messagebox.showerror("Error", "Could not send OTP email. Check your email settings.")
        return False

    for _ in range(3):
        user_otp = simpledialog.askinteger("OTP", "Enter OTP sent to your email:")
        if user_otp is None:
            break
        if user_otp == otp:
            messagebox.showinfo("Success", "OTP Verified")
            return True

    messagebox.showerror("Failed", "OTP Verification Failed")
    return False


# ---------------- USER ---------------- #

def hash_password(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def is_valid_email(email):
    return bool(re.fullmatch(r"[A-Za-z0-9._%+-]+@gmail\.com", email))


def is_strong_password(password):
    if len(password) < 8:
        return False
    if " " in password:
        return False
    has_letter = any(c.isalpha() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)
    return has_letter and has_digit and has_special


def load_users():
    users = {}
    file = os.path.join(BASE_DIR, "users.csv")

    if os.path.exists(file):
        with open(file, "r") as f:
            reader = csv.reader(f)
            next(reader, None)
            for row in reader:
                if len(row) == 3:
                    username, password_hash, email = row
                    users[username] = {"password": password_hash, "email": email}
    return users


def ensure_empty_file(file_path):
    if not os.path.exists(file_path):
        with open(file_path, "w", newline=""):
            pass


def signup():
    u = simpledialog.askstring("Signup", "Enter username:")
    p = simpledialog.askstring("Signup", "Enter password:")
    e = simpledialog.askstring("Signup", "Enter email:")

    if not u or not p or not e:
        messagebox.showerror("Error", "All fields required")
        return

    u = u.strip()
    p = p.strip()
    e = e.strip()

    if u == p:
        messagebox.showerror("Error", "Username and password should not be the same")
        return

    if not is_valid_email(e):
        messagebox.showerror("Error", "Email must end with @gmail.com")
        return

    if not is_strong_password(p):
        messagebox.showerror(
            "Error",
            "Password must contain at least 8 characters, one letter, one digit, one special character, and no spaces"
        )
        return

    users = load_users()

    if u in users:
        messagebox.showerror("Error", "User exists")
        return

    file = os.path.join(BASE_DIR, "users.csv")

    if not os.path.exists(file):
        with open(file, "w", newline="") as f:
            csv.writer(f).writerow(["username", "password", "email"])

    password_hash = hash_password(p)

    with open(file, "a", newline="") as f:
        csv.writer(f).writerow([u, password_hash, e])

    ensure_empty_file(get_user_data_file(u))

    messagebox.showinfo("Success", "Registered successfully!")


# ---------------- HELPERS ---------------- #

def get_user_data_file(u):
    return os.path.join(BASE_DIR, f"{u}_data.csv")


def get_user_model_file(u):
    return os.path.join(BASE_DIR, f"{u}_model.pkl")


def get_history_file():
    return os.path.join(BASE_DIR, "login_history.csv")


def ensure_history_headers():
    """Make sure the login history file has headers."""
    history_file = get_history_file()
    if not os.path.exists(history_file):
        with open(history_file, "w", newline="") as f:
            csv.writer(f).writerow(HISTORY_HEADERS)
    else:
        # Check if first line is a header
        with open(history_file, "r") as f:
            first_line = f.readline().strip()
        if first_line != ",".join(HISTORY_HEADERS):
            # Read existing data and prepend header
            with open(history_file, "r") as f:
                existing = f.read()
            with open(history_file, "w", newline="") as f:
                f.write(",".join(HISTORY_HEADERS) + "\n")
                f.write(existing)


def load_behavior_data(file_path):
    try:
        # If file doesn't exist or is truly empty (0 bytes), return early
        if not os.path.exists(file_path):
            return pd.DataFrame()
        if os.path.getsize(file_path) == 0:
            return pd.DataFrame()

        data = pd.read_csv(file_path, header=None)
        if data.empty:
            return pd.DataFrame()

        while data.shape[1] < BEHAVIOR_COLUMNS:
            data[data.shape[1]] = 0

        data = data.iloc[:, :BEHAVIOR_COLUMNS].fillna(0)
        data = data.apply(pd.to_numeric, errors="coerce").fillna(0)
        # Drop any rows that are all zeros (corrupted/blank rows)
        data = data[(data != 0).any(axis=1)]
        return data
    except Exception:
        return pd.DataFrame()


def update_keystroke_labels():
    global typing_start_time, keystroke_count, backspace_count, inter_key_delays, frozen_typing_time

    if frozen_typing_time is not None:
        elapsed = frozen_typing_time
    elif typing_start_time is not None:
        elapsed = (datetime.datetime.now() - typing_start_time).total_seconds()
    else:
        elapsed = 0

    avg_delay = sum(inter_key_delays) / len(inter_key_delays) if inter_key_delays else 0

    typing_time_label.config(text=f"Typing Time: {elapsed:.2f} sec")
    keystroke_label.config(
        text=f"Keys: {keystroke_count} | Backspaces: {backspace_count} | Avg Delay: {avg_delay:.2f} sec"
    )


def refresh_keystroke_time():
    update_keystroke_labels()
    root.after(200, refresh_keystroke_time)


def reset_keystroke_tracking(clear_labels=False):
    global typing_start_time, last_key_time, keystroke_count, backspace_count, inter_key_delays, frozen_typing_time

    typing_start_time = None
    last_key_time = None
    keystroke_count = 0
    backspace_count = 0
    inter_key_delays = []
    frozen_typing_time = None

    if clear_labels:
        typing_time_label.config(text="Typing Time: -")
        keystroke_label.config(text="Keystroke Dynamics: -")


def track_keystrokes(event):
    global typing_start_time, last_key_time, keystroke_count, backspace_count, inter_key_delays, frozen_typing_time

    ignored_keys = {
        "Shift_L", "Shift_R", "Control_L", "Control_R",
        "Alt_L", "Alt_R", "Caps_Lock", "Tab", "Escape",
        "Left", "Right", "Up", "Down", "Home", "End",
        "Prior", "Next", "Insert"
    }

    if event.keysym in ignored_keys:
        return

    now = datetime.datetime.now()

    if typing_start_time is None:
        typing_start_time = now
        last_key_time = None
        keystroke_count = 0
        backspace_count = 0
        inter_key_delays = []
        frozen_typing_time = None

    if last_key_time is not None:
        delay = (now - last_key_time).total_seconds()
        inter_key_delays.append(delay)

    last_key_time = now
    keystroke_count += 1

    if event.keysym == "BackSpace":
        backspace_count += 1

    update_keystroke_labels()


def start_typing(event):
    track_keystrokes(event)


# ---------------- GRAPHS (FIXED) ---------------- #

def show_typing_graph(username):
    """
    Shows typing time, keystroke count, and avg inter-key delay
    across all successful login attempts in separate subplots.
    Data is only recorded after a fully successful login (Low risk,
    or Medium risk with OTP passed). High risk logins are blocked
    and do NOT save behavior data.
    """
    if not username:
        messagebox.showerror("Error", "Enter your username in the login box first, then click Show Typing Graph.")
        return

    file = get_user_data_file(username)
    data = load_behavior_data(file)

    if data.empty:
        fig, ax = plt.subplots(figsize=(7, 4))
        msg = (
            f"No behavior data recorded yet for \'{username}\'.\n\n"
            "Data is saved only after a fully successful login:\n"
            "  Low risk  → saved automatically\n"
            "  Medium risk → saved after OTP is verified\n"
            "  High risk → login blocked, nothing saved\n\n"
            "Complete at least one successful login, then check again."
        )
        ax.text(0.5, 0.5, msg, ha="center", va="center", fontsize=11,
                bbox=dict(boxstyle="round,pad=0.6", facecolor="#f0f4ff", edgecolor="#aac"))
        ax.axis("off")
        ax.set_title(f"Typing Pattern — {username}", fontsize=13, fontweight="bold")
        plt.tight_layout()
        plt.show()
        return

    attempts_x = list(range(1, len(data) + 1))

    fig, axes = plt.subplots(3, 1, figsize=(8, 9), sharex=True)
    fig.suptitle(f"Typing Behavior Analysis — {username}", fontsize=14, fontweight="bold")

    # Plot 1: Typing time
    axes[0].plot(attempts_x, data[0], marker="o", color="steelblue", linewidth=1.8)
    axes[0].set_ylabel("Typing Time (sec)")
    axes[0].set_title("Typing Speed")
    axes[0].grid(True, alpha=0.4)

    # Plot 2: Keystroke count
    axes[1].plot(attempts_x, data[4], marker="s", color="darkorange", linewidth=1.8)
    axes[1].set_ylabel("Keystroke Count")
    axes[1].set_title("Keystroke Count per Attempt")
    axes[1].grid(True, alpha=0.4)

    # Plot 3: Average inter-key delay
    axes[2].plot(attempts_x, data[6], marker="^", color="green", linewidth=1.8)
    axes[2].set_ylabel("Avg Delay (sec)")
    axes[2].set_xlabel("Login Attempt #")
    axes[2].set_title("Average Inter-Key Delay")
    axes[2].grid(True, alpha=0.4)

    plt.tight_layout()
    plt.show()


def show_security_graph():
    file = get_history_file()

    if not os.path.exists(file):
        fig, ax = plt.subplots()
        ax.text(0.5, 0.5, "No security history available yet.", ha="center", va="center", fontsize=13)
        ax.axis("off")
        plt.show()
        return

    try:
        data = pd.read_csv(file)  # Now has headers
        if data.empty:
            fig, ax = plt.subplots()
            ax.text(0.5, 0.5, "No security history available yet.", ha="center", va="center", fontsize=13)
            ax.axis("off")
            plt.show()
            return

        risk_col = "Risk Level"
        low    = (data[risk_col] == "Low").sum()
        medium = (data[risk_col] == "Medium").sum()
        high   = (data[risk_col] == "High").sum()

        fig, axes = plt.subplots(1, 2, figsize=(10, 5))
        fig.suptitle("Security Analysis", fontsize=14, fontweight="bold")

        # Bar chart
        bars = axes[0].bar(["Low", "Medium", "High"], [low, medium, high],
                           color=["green", "orange", "red"], edgecolor="black", linewidth=0.7)
        axes[0].set_ylabel("Login Count")
        axes[0].set_title("Risk Level Distribution")
        for bar, val in zip(bars, [low, medium, high]):
            if val > 0:
                axes[0].text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.1,
                             str(val), ha="center", fontsize=11)

        # Pie chart
        sizes = [low, medium, high]
        labels_pie = ["Low", "Medium", "High"]
        colors_pie = ["green", "orange", "red"]
        non_zero = [(s, l, c) for s, l, c in zip(sizes, labels_pie, colors_pie) if s > 0]
        if non_zero:
            s_, l_, c_ = zip(*non_zero)
            axes[1].pie(s_, labels=l_, colors=c_, autopct="%1.1f%%", startangle=140)
        axes[1].set_title("Risk Level Share")

        plt.tight_layout()
        plt.show()
    except Exception as e:
        messagebox.showerror("Error", f"Could not load security data:\n{e}")


# ---------------- DASHBOARD (FIXED) ---------------- #

def show_dashboard():
    """
    FIX: Previously read CSV as raw plain text — no headers, no formatting.
    Now parses the CSV properly and displays it in a scrollable table (Treeview).
    """
    ensure_history_headers()
    history_file = get_history_file()

    win = tk.Toplevel()
    win.title("Admin Dashboard — Login History")
    win.geometry("860x480")

    # Title
    tk.Label(win, text="Login History", font=("Arial", 14, "bold")).pack(pady=(12, 4))

    # Check if file is empty or only has header
    try:
        data = pd.read_csv(history_file)
    except Exception:
        data = pd.DataFrame()

    if data.empty:
        tk.Label(win, text="No login history available yet.", font=("Arial", 12),
                 fg="gray").pack(expand=True)
        return

    # Summary bar
    total   = len(data)
    low     = (data["Risk Level"] == "Low").sum()
    medium  = (data["Risk Level"] == "Medium").sum()
    high    = (data["Risk Level"] == "High").sum()

    summary = tk.Frame(win, bd=1, relief="groove", padx=10, pady=6)
    summary.pack(fill="x", padx=12, pady=4)
    tk.Label(summary, text=f"Total Logins: {total}", font=("Arial", 10)).pack(side="left", padx=10)
    tk.Label(summary, text=f"Low Risk: {low}",    fg="green",  font=("Arial", 10, "bold")).pack(side="left", padx=10)
    tk.Label(summary, text=f"Medium Risk: {medium}", fg="orange", font=("Arial", 10, "bold")).pack(side="left", padx=10)
    tk.Label(summary, text=f"High Risk: {high}",  fg="red",    font=("Arial", 10, "bold")).pack(side="left", padx=10)

    # Scrollable table using Treeview
    frame = tk.Frame(win)
    frame.pack(fill="both", expand=True, padx=12, pady=6)

    scroll_y = tk.Scrollbar(frame, orient="vertical")
    scroll_x = tk.Scrollbar(frame, orient="horizontal")

    cols = list(data.columns)
    tree = ttk.Treeview(frame, columns=cols, show="headings",
                        yscrollcommand=scroll_y.set, xscrollcommand=scroll_x.set)

    scroll_y.config(command=tree.yview)
    scroll_x.config(command=tree.xview)
    scroll_y.pack(side="right", fill="y")
    scroll_x.pack(side="bottom", fill="x")
    tree.pack(fill="both", expand=True)

    # Set column headings and widths
    col_widths = {"Date": 90, "Time": 70, "Username": 110, "Device": 80,
                  "Location": 110, "Risk Score": 90, "Risk Level": 90}
    for col in cols:
        tree.heading(col, text=col)
        tree.column(col, width=col_widths.get(col, 100), anchor="center")

    # Color rows by risk level
    tree.tag_configure("Low",    background="#e8f5e9")
    tree.tag_configure("Medium", background="#fff3e0")
    tree.tag_configure("High",   background="#ffebee")

    for _, row in data.iterrows():
        level = str(row.get("Risk Level", ""))
        tree.insert("", "end", values=list(row), tags=(level,))

    # Button bar
    btn_frame = tk.Frame(win)
    btn_frame.pack(pady=8)

    def export_csv():
        import shutil
        dest = os.path.join(BASE_DIR, f"login_history_export_{datetime.date.today()}.csv")
        shutil.copy(history_file, dest)
        messagebox.showinfo("Exported", f"Saved to:\n{dest}")

    def refresh_dashboard():
        win.destroy()
        show_dashboard()

    tk.Button(btn_frame, text="Refresh", command=refresh_dashboard,
              bg="#2E7D32", fg="white", padx=10, pady=4).pack(side="left", padx=8)
    tk.Button(btn_frame, text="Export CSV", command=export_csv,
              bg="#1565C0", fg="white", padx=10, pady=4).pack(side="left", padx=8)


# ---------------- LOGIN ---------------- #

def login():
    global attempts, typing_start_time, keystroke_count, backspace_count, inter_key_delays, last_key_time, frozen_typing_time

    u = username_entry.get().strip()
    p = password_entry.get().strip()
    users = load_users()

    typing_time = (datetime.datetime.now() - typing_start_time).total_seconds() if typing_start_time else 0
    avg_inter_key_delay = sum(inter_key_delays) / len(inter_key_delays) if inter_key_delays else 0

    # Freeze the displayed time so it stays visible after login click
    frozen_typing_time = typing_time
    typing_start_time = None
    last_key_time = None
    update_keystroke_labels()
    root.update_idletasks()

    if u not in users or users[u]["password"] != hash_password(p):
        messagebox.showerror("Error", "Invalid credentials")
        reset_keystroke_tracking(clear_labels=True)
        return

    user_email = users[u]["email"]

    now = datetime.datetime.now()
    hour = now.hour

    device = platform.system()
    device_id = {"Windows": 1, "Linux": 2}.get(device, 3)

    g = geocoder.ip("me")
    location = g.city if g.city else "Unknown"
    location_id = abs(hash(location)) % 100

    data_file  = get_user_data_file(u)
    model_file = get_user_model_file(u)

    ensure_history_headers()
    history_file = get_history_file()

    anomaly = 0
    reasons = []
    risk_score = 0

    ensure_empty_file(data_file)

    # Load existing behavior data for this user
    data = load_behavior_data(data_file)
    bootstrap_mode = len(data) < 5  # Not enough data yet to do AI checks

    # ── Keystroke behavior checks (only when we have history) ──
    # BUG FIX: Previously ran these checks even when data was empty,
    # causing abs(backspace_count - 0) > 2 to always fire and block every login.
    # Now skipped during bootstrap phase (first 5 logins).
    if not bootstrap_mode and not data.empty:
        historical_delay      = data[6].mean()
        historical_backspaces = data[5].mean()

        # Only flag delay if historical average is meaningful (> 0.05 sec)
        if historical_delay > 0.05 and abs(avg_inter_key_delay - historical_delay) > 1.0:
            anomaly += 1
            reasons.append("Keystroke rhythm unusual")

        # Only flag backspaces if difference is more than 3 (less sensitive)
        if historical_backspaces > 0 and abs(backspace_count - historical_backspaces) > 3:
            anomaly += 1
            reasons.append("Backspace pattern unusual")

    # ── Train / update AI model (only when enough data exists) ──
    if not bootstrap_mode:
        model_exists = os.path.exists(model_file)
        if not model_exists:
            model = IsolationForest(contamination=0.2, random_state=42)
            model.fit(data)
            joblib.dump(model, model_file)
        else:
            model_mtime = os.path.getmtime(model_file)
            data_mtime  = os.path.getmtime(data_file)
            if data_mtime > model_mtime:
                model = IsolationForest(contamination=0.2, random_state=42)
                model.fit(data)
                joblib.dump(model, model_file)

    # ── AI prediction (only after model exists) ──
    if not bootstrap_mode and os.path.exists(model_file):
        model = joblib.load(model_file)
        sample = [[typing_time, hour, device_id, location_id, keystroke_count, backspace_count, avg_inter_key_delay]]
        pred  = model.predict(sample)
        score = model.decision_function(sample)

        ai_risk    = round(max(0, min(100, (1 - score[0]) * 100)), 2)
        risk_score = ai_risk

        if pred[0] == -1:
            anomaly += 1
            reasons.append("AI anomaly")

    # ── Typing deviation from historical average ──
    if not bootstrap_mode and not data.empty and abs(typing_time - data[0].mean()) > 5:
        anomaly += 1
        reasons.append("Typing deviation")

    # ── Location change check ──
    try:
        hist = pd.read_csv(history_file)
        if not hist.empty:
            last = hist[hist["Username"] == u]
            if not last.empty and last.iloc[-1]["Location"] != location:
                anomaly += 1
                reasons.append("New location")
    except Exception:
        pass

    # ── During bootstrap: always Low risk so data can accumulate ──
    if bootstrap_mode:
        reasons = [f"Learning mode ({len(data)}/5 logins recorded)"]

    # Final risk level
    # During bootstrap (first 5 logins), always Low so data can be collected
    if bootstrap_mode:
        level, color = "Low", "green"
        risk_score = 0
    elif anomaly == 0:
        level, color = "Low", "green"
        risk_score = min(risk_score, 30)
    elif anomaly == 1:
        level, color = "Medium", "orange"
        risk_score = max(31, min(max(risk_score, 50), 70))
    else:
        level, color = "High", "red"
        risk_score = max(71, min(max(risk_score, 80), 100))

    # Update UI
    typing_time_label.config(text=f"Typing Time: {typing_time:.2f} sec")
    keystroke_label.config(
        text=f"Keys: {keystroke_count} | Backspaces: {backspace_count} | Avg Delay: {avg_inter_key_delay:.2f} sec"
    )
    risk_label.config(text=f"{level} ({risk_score}%)", fg=color)
    reason_label.config(text="Reason: " + ", ".join(reasons) if reasons else "Normal")
    root.update_idletasks()

    if level == "Medium":
        if not verify_otp(user_email):
            reset_keystroke_tracking(clear_labels=False)
            return

    if level == "High":
        messagebox.showerror("Blocked", "High Risk Login — access denied.")
        reset_keystroke_tracking(clear_labels=False)
        return

    messagebox.showinfo("Success", "Login Successful!")

    # Save login history (with headers already ensured)
    with open(history_file, "a", newline="") as f:
        csv.writer(f).writerow([
            datetime.date.today(),
            now.strftime("%H:%M:%S"),
            u,
            device,
            location,
            risk_score,
            level
        ])

    # Save behavior row
    with open(data_file, "a", newline="") as f:
        csv.writer(f).writerow([
            typing_time,
            hour,
            device_id,
            location_id,
            keystroke_count,
            backspace_count,
            avg_inter_key_delay
        ])

    reset_keystroke_tracking(clear_labels=False)


# ---------------- UI ---------------- #

root = tk.Tk()
root.title("AI Login System")
root.geometry("450x650")

tk.Label(root, text="Login System", font=("Arial", 16)).pack(pady=20)

tk.Label(root, text="Username").pack()
username_entry = tk.Entry(root)
username_entry.pack()
username_entry.bind("<KeyPress>", start_typing)

tk.Label(root, text="Password").pack()
password_entry = tk.Entry(root, show="*")
password_entry.pack()
password_entry.bind("<KeyPress>", start_typing)

tk.Button(root, text="Login", command=login).pack(pady=10)
tk.Button(root, text="Signup", command=signup).pack()

tk.Button(root, text="Show Typing Graph",
          command=lambda: show_typing_graph(username_entry.get())).pack(pady=5)

tk.Button(root, text="Security Analysis",
          command=show_security_graph).pack(pady=5)

tk.Button(root, text="Admin Dashboard",
          command=show_dashboard).pack(pady=5)

tk.Label(root, text="Security Status").pack(pady=10)

typing_time_label = tk.Label(root, text="Typing Time: -", font=("Arial", 12))
typing_time_label.pack()

keystroke_label = tk.Label(root, text="Keystroke Dynamics: -", font=("Arial", 11), wraplength=420)
keystroke_label.pack(pady=5)

risk_label = tk.Label(root, text="N/A", font=("Arial", 14))
risk_label.pack()

reason_label = tk.Label(root, text="Reason: -", wraplength=420)
reason_label.pack(pady=5)

refresh_keystroke_time()
root.mainloop()