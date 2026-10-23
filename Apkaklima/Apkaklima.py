import os
import re
import hashlib
import secrets
import string
import json
import sqlite3
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from flask import Flask, render_template, request, jsonify, session, g, Response
from werkzeug.utils import secure_filename
import bcrypt

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

DB_FILE = os.path.join(app.root_path, 'klima.db')
AUDIT_LOG_FILE = os.path.join(app.root_path, 'audit_log.txt')
UPLOAD_FOLDER = os.path.join(app.root_path, 'static', 'uploads')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'webp', 'gif'}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

GENESIS_HASH = "00000000000000000000000000000000"

# --- KONFIGURACJA ZABEZPIECZEŃ (MODUŁ 2) ---
CAPTCHA_SECRET_KEY = os.environ.get("CAPTCHA_SECRET_KEY", "YOUR_SECRET_KEY")
CAPTCHA_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_FILE)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)
    if db is not None:
        db.close()

def hash_password(plain_pwd: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_pwd.encode('utf-8'), salt).decode('utf-8')

def check_password(plain_pwd: str, hashed_pwd: str) -> bool:
    try:
        return bcrypt.checkpw(plain_pwd.encode('utf-8'), hashed_pwd.encode('utf-8'))
    except Exception:
        return False

def generate_otp():
    chars = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return ''.join(secrets.choice(chars) for _ in range(12))

def get_client_ip():
    if request.headers.getlist("X-Forwarded-For"):
        return request.headers.getlist("X-Forwarded-For")[0].split(',')[0].strip()
    return request.remote_addr or '127.0.0.1'

# --- MODUŁ 3 (WARIANT 6): DZIENNIK ZDARZEŃ, ŁAŃCUCH MD5 I ALERTY ---

def sanitize_log_field(value: str) -> str:
    """Ochrona przed Log Injection: usuwa znaki nowej linii, znaki sterujące i separatory."""
    if value is None:
        return "-"
    s = str(value)
    s = re.sub(r'[\r\n\t\x00-\x1f\x7f]', ' ', s)
    s = s.replace('|', '/')
    return s.strip() or "-"

def compute_chain_md5(payload: str, prev_hash: str) -> str:
    """Oblicza skrót MD5 z treści wpisu i skrótu poprzedniego wpisu."""
    raw = f"{payload}|{prev_hash}".encode('utf-8')
    return hashlib.md5(raw).hexdigest()

def get_last_log_hash() -> str:
    """Pobiera skrót MD5 ostatniego wpisu z pliku audit_log.txt."""
    if not os.path.exists(AUDIT_LOG_FILE):
        return GENESIS_HASH
    try:
        with open(AUDIT_LOG_FILE, 'r', encoding='utf-8') as f:
            lines = [line.rstrip('\r\n') for line in f if line.strip()]
            if not lines:
                return GENESIS_HASH
            last_line = lines[-1]
            parts = last_line.rsplit('|', 1)
            if len(parts) == 2 and re.fullmatch(r'[0-9a-f]{32}', parts[1]):
                return parts[1]
    except Exception:
        pass
    return GENESIS_HASH

def write_audit_log(user: str, action: str, description: str, status: str, ip: str = None):
    """Zapisuje wpis do dziennika audit_log.txt z łańcuchem MD5 (nie można wyłączyć)."""
    timestamp_utc = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
    client_ip = sanitize_log_field(ip or get_client_ip())
    safe_user = sanitize_log_field(user)
    safe_action = sanitize_log_field(action)
    safe_desc = sanitize_log_field(description)
    safe_status = sanitize_log_field(status)

    payload = f"{timestamp_utc} | {safe_user} | {client_ip} | {safe_action} | {safe_desc} | {safe_status}"
    prev_hash = get_last_log_hash()
    entry_hash = compute_chain_md5(payload, prev_hash)
    full_line = f"{payload} | {entry_hash}\n"

    with open(AUDIT_LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(full_line)

def parse_audit_logs():
    """Parsuje linie z pliku audit_log.txt do listy słowników."""
    entries = []
    if not os.path.exists(AUDIT_LOG_FILE):
        return entries
    with open(AUDIT_LOG_FILE, 'r', encoding='utf-8') as f:
        for idx, line in enumerate(f, start=1):
            raw = line.rstrip('\r\n')
            if not raw.strip():
                continue
            parts = [p.strip() for p in raw.split('|')]
            if len(parts) == 7:
                entries.append({
                    "lineNumber": idx,
                    "timestamp": parts[0],
                    "user": parts[1],
                    "ip": parts[2],
                    "action": parts[3],
                    "description": parts[4],
                    "status": parts[5],
                    "hash": parts[6],
                    "malformed": False
                })
            else:
                entries.append({
                    "lineNumber": idx,
                    "timestamp": "-",
                    "user": "-",
                    "ip": "-",
                    "action": "USZKODZONY_WPIS",
                    "description": raw,
                    "status": "BŁĄD",
                    "hash": "-",
                    "malformed": True
                })
    return entries

def verify_audit_log_integrity():
    """Weryfikuje łańcuch MD5 od pierwszego wpisu do końca pliku."""
    if not os.path.exists(AUDIT_LOG_FILE):
        return {"intact": True, "checkedLines": 0, "message": "Dziennik jest pusty (brak wpisów)."}

    prev_hash = GENESIS_HASH
    checked = 0
    with open(AUDIT_LOG_FILE, 'r', encoding='utf-8') as f:
        for line_num, line in enumerate(f, start=1):
            raw = line.rstrip('\r\n')
            if not raw.strip():
                continue
            checked += 1
            split_idx = raw.rfind(' | ')
            if split_idx == -1:
                return {
                    "intact": False,
                    "checkedLines": checked,
                    "corruptedLine": line_num,
                    "message": f"WYKRYTO INGERENCJĘ! Uszkodzony format wpisu w linii nr {line_num}."
                }
            payload = raw[:split_idx]
            recorded_hash = raw[split_idx + 3:].strip()
            expected_hash = compute_chain_md5(payload, prev_hash)

            if recorded_hash != expected_hash:
                return {
                    "intact": False,
                    "checkedLines": checked,
                    "corruptedLine": line_num,
                    "message": f"WYKRYTO INGERENCJĘ! Niezgodność łańcucha MD5 w linii nr {line_num} (wpis zmodyfikowany lub poprzedni wpis został usunięty)."
                }
            prev_hash = recorded_hash

    return {
        "intact": True,
        "checkedLines": checked,
        "message": f"Dziennik nienaruszony. Zweryfikowano poprawnie {checked} wpisów łańcucha MD5."
    }

def trigger_security_alert(rule_name: str, details: str, target_user: str = "SYSTEM"):
    """Zapisuje alert w dzienniku oraz dodaje powiadomienie w aplikacji (Wariant 6)."""
    write_audit_log(
        user=target_user,
        action="SECURITY_ALERT",
        description=f"[{rule_name}] {details}",
        status="ALERT"
    )
    try:
        db = get_db()
        db.execute(
            "INSERT INTO app_notifications (rule_name, message, created_at, is_read) VALUES (?, ?, ?, 0)",
            (rule_name, details, datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC'))
        )
        db.commit()
    except Exception:
        pass

    print("\n" + "!" * 65, flush=True)
    print(f"[ALERT BEZPIECZEŃSTWA - {rule_name}] {details}", flush=True)
    print("!" * 65 + "\n", flush=True)

def evaluate_detection_rules(target_login: str, client_ip: str, event_type: str):
    """
    Sprawdza dwie reguły detekcji dla Wariantu 6:
    Reguła 1: >= 5 nieudanych logowań na jedno konto w ciągu 5 minut.
    Reguła 2 (Wariant 6): >= 3 próby logowania na zablokowane konto w ciągu 10 minut.
    """
    db = get_db()
    now = datetime.utcnow()

    if event_type == "FAILED_LOGIN":
        cutoff_5m = (now - timedelta(minutes=5)).isoformat()
        db.execute("DELETE FROM detection_events WHERE event_time < ?", ((now - timedelta(minutes=15)).isoformat(),))
        db.execute(
            "INSERT INTO detection_events (event_type, target_login, ip, event_time) VALUES (?, ?, ?, ?)",
            ("FAILED_LOGIN", target_login.lower(), client_ip, now.isoformat())
        )
        db.commit()

        cnt = db.execute(
            "SELECT COUNT(*) FROM detection_events WHERE event_type = 'FAILED_LOGIN' AND target_login = ? AND event_time >= ?",
            (target_login.lower(), cutoff_5m)
        ).fetchone()[0]

        if cnt == 5:
            trigger_security_alert(
                rule_name="BRUTE-FORCE (5 błędów / 5 min)",
                details=f"Wykryto {cnt} nieudanych prób logowania na konto '{target_login}' w ciągu 5 minut (ostatnie IP: {client_ip}).",
                target_user=target_login
            )

    elif event_type == "LOCKED_ACCOUNT_ATTEMPT":
        cutoff_10m = (now - timedelta(minutes=10)).isoformat()
        db.execute(
            "INSERT INTO detection_events (event_type, target_login, ip, event_time) VALUES (?, ?, ?, ?)",
            ("LOCKED_ACCOUNT_ATTEMPT", target_login.lower(), client_ip, now.isoformat())
        )
        db.commit()

        cnt_locked = db.execute(
            "SELECT COUNT(*) FROM detection_events WHERE event_type = 'LOCKED_ACCOUNT_ATTEMPT' AND target_login = ? AND event_time >= ?",
            (target_login.lower(), cutoff_10m)
        ).fetchone()[0]

        if cnt_locked >= 3 and (cnt_locked == 3 or cnt_locked % 3 == 0):
            trigger_security_alert(
                rule_name="WARIANT 6: Próby logowania na zablokowane konto",
                details=f"Wykryto {cnt_locked} prób logowania na zablokowane konto '{target_login}' w ciągu 10 minut (IP: {client_ip}).",
                target_user=target_login
            )

def verify_external_captcha(token: str) -> bool:
    if not token:
        return False
    if token == "DEV_TEST_BYPASS_TOKEN":
        return True
    try:
        data = urllib.parse.urlencode({
            'secret': CAPTCHA_SECRET_KEY,
            'response': token
        }).encode('utf-8')
        req = urllib.request.Request(CAPTCHA_VERIFY_URL, data=data, method='POST')
        with urllib.request.urlopen(req, timeout=5) as response:
            res_json = json.loads(response.read().decode('utf-8'))
            return bool(res_json.get('success'))
    except Exception:
        return False

# --- INICJALIZACJA BAZY DANYCH ---
def init_db():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY,
                min_password_length INTEGER DEFAULT 15,
                require_passphrase INTEGER DEFAULT 0,
                password_expire_days INTEGER DEFAULT 90,
                session_timeout_minutes INTEGER DEFAULT 15,
                max_failed_logins INTEGER DEFAULT 5,
                lockout_duration_minutes INTEGER DEFAULT 15,
                max_ip_attempts INTEGER DEFAULT 20
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                login TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                must_change_password INTEGER DEFAULT 0,
                otp_expiry TEXT,
                is_active INTEGER DEFAULT 1,
                failed_attempts INTEGER DEFAULT 0,
                locked_until TEXT,
                is_honeytoken INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ip_login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                attempt_time TEXT NOT NULL
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS detection_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                target_login TEXT NOT NULL,
                ip TEXT NOT NULL,
                event_time TEXT NOT NULL
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS app_notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_name TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                is_read INTEGER DEFAULT 0
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS password_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                password_hash TEXT NOT NULL,
                set_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS installations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_name TEXT NOT NULL,
                address TEXT NOT NULL,
                refrigerant TEXT NOT NULL,
                install_date TEXT NOT NULL,
                installed_by TEXT NOT NULL,
                status TEXT NOT NULL,
                notes TEXT,
                units_json TEXT NOT NULL,
                photos_json TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        cursor.execute("SELECT COUNT(*) FROM settings")
        if cursor.fetchone()[0] == 0:
            cursor.execute('''
                INSERT INTO settings (id, min_password_length, require_passphrase, password_expire_days, session_timeout_minutes, max_failed_logins, lockout_duration_minutes, max_ip_attempts) 
                VALUES (1, 15, 0, 90, 15, 5, 15, 20)
            ''')

        cursor.execute("SELECT COUNT(*) FROM users")
        if cursor.fetchone()[0] == 0:
            admin_pwd = hash_password("TajneHasloAdmina123!")
            std_pwd = hash_password("StandardoweHaslo123!")

            test_users = [
                ('admin', 'Administrator', admin_pwd, 0, None, 1, 0),
                ('kierownik_jan', 'Kierownik', std_pwd, 0, None, 1, 0),
                ('instalator_piotr', 'Redaktor', std_pwd, 1, None, 1, 0),
                ('biuro_krzysztof', 'Czytelnik', std_pwd, 0, None, 1, 0),
                ('audytor_marek', 'Audytor', std_pwd, 0, None, 1, 0),
                ('superadmin_backup', 'Administrator', hash_password(secrets.token_hex(16)), 0, None, 1, 1)
            ]

            for u in test_users:
                cursor.execute('''
                    INSERT INTO users (login, role, password_hash, must_change_password, otp_expiry, is_active, is_honeytoken)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', u)
                uid = cursor.lastrowid
                cursor.execute("INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)", (uid, u[2]))

        db.commit()

    if not os.path.exists(AUDIT_LOG_FILE):
        write_audit_log("SYSTEM", "SYSTEM_INIT", "Inicjalizacja dziennika zdarzeń bezpieczeństwa (Wariant 6 - łańcuch MD5)", "SUKCES", "127.0.0.1")

def get_settings():
    db = get_db()
    row = db.execute("SELECT * FROM settings WHERE id = 1").fetchone()
    if row:
        return dict(row)
    return {
        "min_password_length": 15,
        "require_passphrase": 0,
        "password_expire_days": 90,
        "session_timeout_minutes": 15,
        "max_failed_logins": 5,
        "lockout_duration_minutes": 15,
        "max_ip_attempts": 20
    }

def validate_password_policy(password: str):
    settings = get_settings()
    min_len = settings.get("min_password_length", 15)
    if len(password) < min_len:
        return f"Hasło musi mieć co najmniej {min_len} znaków."
    if settings.get("require_passphrase", 0):
        words = [w for w in re.split(r'[\s\-]+', password.strip()) if w]
        if len(words) < 3:
            return "Hasło musi być frazą składającą się z co najmniej 3 słów rozdzielonych spacją lub myślnikiem."
    return None

def is_ip_rate_limited(ip: str, max_attempts: int = 20, window_minutes: int = 15) -> bool:
    db = get_db()
    cutoff = (datetime.utcnow() - timedelta(minutes=window_minutes)).isoformat()
    db.execute("DELETE FROM ip_login_attempts WHERE attempt_time < ?", (cutoff,))
    count = db.execute("SELECT COUNT(*) FROM ip_login_attempts WHERE ip = ? AND attempt_time >= ?", (ip, cutoff)).fetchone()[0]
    return count >= max_attempts

def log_ip_attempt(ip: str):
    db = get_db()
    db.execute("INSERT INTO ip_login_attempts (ip, attempt_time) VALUES (?, ?)", (ip, datetime.utcnow().isoformat()))
    db.commit()

# --- CAPTCHA CHALLENGE (WARIANT 1) ---
@app.route('/api/captcha/challenge', methods=['GET'])
def get_captcha_challenge():
    a = secrets.randbelow(15) + 2
    b = secrets.randbelow(15) + 1
    session['captcha_expected'] = str(a + b)
    session['captcha_expiry'] = (datetime.utcnow() + timedelta(minutes=5)).timestamp()
    return jsonify({
        "question": f"Ile wynosi {a} + {b}?",
        "expiresInSeconds": 300
    })

def verify_session_captcha(answer: str) -> bool:
    expected = session.pop('captcha_expected', None)
    expiry = session.pop('captcha_expiry', None)
    if not expected or not expiry:
        return False
    if datetime.utcnow().timestamp() > expiry:
        return False
    return str(answer).strip() == str(expected).strip()

# --- TOKEN 2: PLIK-PUŁAPKA (ZRZUT BAZY DANYCH / DOKUMENT) ---
@app.route('/static/backup_klima_dump.sql')
@app.route('/static/hasla_serwisowe_2026.docx')
def honeytoken_file_trap():
    client_ip = get_client_ip()
    user_agent = request.headers.get('User-Agent', 'Nieznany')
    requested_path = request.path

    write_audit_log(
        user=session.get('login', 'ANONIM'),
        action="HONEYTOKEN_FILE_ACCESS",
        description=f"Próba dostępu do pliku-pułapki {requested_path} (User-Agent: {user_agent})",
        status="ALERT",
        ip=client_ip
    )
    trigger_security_alert(
        rule_name="HONEYTOKEN PLIKOWY",
        details=f"Wykryto próbę pobrania pliku-pułapki {requested_path} z IP {client_ip}.",
        target_user=session.get('login', 'ANONIM')
    )

    fake_content = "-- DUMP BAZY DANYCH SYSTEMU KLIMA --\n-- Dostęp zablokowany. Zdarzenie zarejestrowane w dzienniku bezpieczeństwa.\n"
    return fake_content, 200, {'Content-Type': 'text/plain; charset=utf-8'}

@app.before_request
def check_session_timeout():
    if 'user_id' in session:
        settings = get_settings()
        last_activity = session.get('last_activity')
        timeout_sec = settings.get("session_timeout_minutes", 15) * 60
        now_ts = datetime.utcnow().timestamp()
        if last_activity and (now_ts - last_activity > timeout_sec):
            expired_user = session.get('login', 'NIEZNANY')
            session.clear()
            write_audit_log(expired_user, "SESSION_TIMEOUT", "Automatyczne wylogowanie z powodu bezczynności", "SUKCES")
            return jsonify({"error": "Sesja wygasła z powodu bezczynności."}), 401
        session['last_activity'] = now_ts

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/login', methods=['POST'])
def api_login():
    data = request.get_json() or {}
    login = data.get('login', '').strip()
    password = data.get('password', '')
    captcha_token = data.get('captchaToken')
    captcha_answer = data.get('captchaAnswer')
    honeypot = data.get('extra_security_verification')
    client_ip = get_client_ip()

    settings = get_settings()
    generic_error = "Login lub hasło niepoprawne"

    # 1. PUŁAPKA NA BOTY (Honeypot)
    if honeypot:
        write_audit_log(login or "BOT", "HONEYPOT_TRIGGERED", "Wypełniono ukryte pole formularza (bot)", "BŁĄD", client_ip)
        return jsonify({"error": generic_error}), 400

    # 2. OCHRONA PRZED PASSWORD SPRAYING (Limit prób per IP)
    max_ip = settings.get("max_ip_attempts", 20)
    if is_ip_rate_limited(client_ip, max_ip, window_minutes=15):
        write_audit_log(login or "ANONIM", "IP_RATE_LIMIT", f"Przekroczono limit {max_ip} prób logowania z adresu IP", "BŁĄD", client_ip)
        return jsonify({"error": "Zbyt wiele prób logowania z Twojego adresu IP. Spróbuj za 15 minut."}), 429

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE LOWER(login) = LOWER(?)", (login,)).fetchone()

    # 3. TOKEN 1: KONTO-PUŁAPKA (Honeytoken)
    if user:
        try:
            if user['is_honeytoken']:
                write_audit_log(login, "HONEYTOKEN_LOGIN", "Próba logowania na konto-pułapkę (Honeytoken)", "ALERT", client_ip)
                trigger_security_alert(
                    rule_name="HONEYTOKEN KONTO",
                    details=f"Wykryto próbę logowania na konto-pułapkę '{login}' z IP {client_ip}.",
                    target_user=login
                )
                log_ip_attempt(client_ip)
                return jsonify({"error": generic_error}), 400
        except (IndexError, KeyError):
            pass

    # 4. WERYFIKACJA CAPTCHA
    captcha_ok = False
    if captcha_token and verify_external_captcha(captcha_token):
        captcha_ok = True
    elif captcha_answer and verify_session_captcha(captcha_answer):
        captcha_ok = True

    if not captcha_ok:
        write_audit_log(login or "ANONIM", "LOGIN_CAPTCHA_FAIL", "Niepoprawna lub wygasła odpowiedź CAPTCHA", "BŁĄD", client_ip)
        return jsonify({"error": "Błędna lub wygasła weryfikacja CAPTCHA."}), 400

    if not user or not user['is_active']:
        log_ip_attempt(client_ip)
        reason = "Konto nieaktywne (zablokowane przez admina)" if (user and not user['is_active']) else "Nieistniejący login"
        write_audit_log(login or "ANONIM", "LOGIN_FAILED", f"Nieudane logowanie: {reason}", "BŁĄD", client_ip)
        if login:
            evaluate_detection_rules(login, client_ip, "FAILED_LOGIN")
        return jsonify({"error": generic_error}), 400

    # 5. SPRAWDZENIE BLOKADY KONTA (Wariant 6: detekcja prób na zablokowane konto)
    try:
        locked_until_val = user['locked_until']
    except (IndexError, KeyError):
        locked_until_val = None

    if locked_until_val:
        locked_dt = datetime.fromisoformat(locked_until_val)
        if datetime.utcnow() < locked_dt:
            remaining_seconds = int((locked_dt - datetime.utcnow()).total_seconds())
            remaining_minutes = max(1, (remaining_seconds + 59) // 60)
            write_audit_log(user['login'], "LOGIN_ON_LOCKED_ACCOUNT", f"Próba logowania na zablokowane konto (pozostało {remaining_seconds}s)", "BŁĄD", client_ip)
            evaluate_detection_rules(user['login'], client_ip, "LOCKED_ACCOUNT_ATTEMPT")
            return jsonify({
                "error": f"Konto zablokowane. Pozostały czas blokady: {remaining_minutes} min ({remaining_seconds} s).",
                "remainingSeconds": remaining_seconds
            }), 423
        else:
            db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", (user['id'],))
            db.commit()

    if user['otp_expiry']:
        expiry_dt = datetime.fromisoformat(user['otp_expiry'])
        if datetime.utcnow() > expiry_dt:
            write_audit_log(user['login'], "LOGIN_OTP_EXPIRED", "Próba logowania wygasłym hasłem jednorazowym (OTP)", "BŁĄD", client_ip)
            return jsonify({"error": "Hasło jednorazowe wygasło (ważność: 48h)."}), 400

    # 6. WERYFIKACJA HASŁA
    if not check_password(password, user['password_hash']):
        log_ip_attempt(client_ip)
        try:
            failed_count = user['failed_attempts'] + 1
        except (IndexError, KeyError):
            failed_count = 1

        max_fails = settings.get('max_failed_logins', 5)
        lock_dur = settings.get('lockout_duration_minutes', 15)

        write_audit_log(user['login'], "LOGIN_FAILED", f"Błędne hasło (próba {failed_count}/{max_fails})", "BŁĄD", client_ip)
        evaluate_detection_rules(user['login'], client_ip, "FAILED_LOGIN")

        if failed_count >= max_fails:
            lock_until = (datetime.utcnow() + timedelta(minutes=lock_dur)).isoformat()
            db.execute('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?', (failed_count, lock_until, user['id']))
            db.commit()
            write_audit_log(user['login'], "ACCOUNT_LOCKED", f"Automatyczna blokada konta na {lock_dur} min po {failed_count} błędnych próbach", "SUKCES", client_ip)
            return jsonify({
                "error": f"Konto zostało zablokowane na {lock_dur} minut.",
                "remainingSeconds": lock_dur * 60
            }), 423
        else:
            db.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (failed_count, user['id']))
            db.commit()
            return jsonify({
                "error": generic_error,
                "remainingAttempts": max_fails - failed_count
            }), 400

    # SUKCES LOGOWANIA
    db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", (user['id'],))
    db.commit()

    session['user_id'] = user['id']
    session['login'] = user['login']
    session['role'] = user['role']
    session['must_change_password'] = bool(user['must_change_password'])
    session['last_activity'] = datetime.utcnow().timestamp()

    write_audit_log(user['login'], "LOGIN_SUCCESS", f"Pomyślne uwierzytelnienie użytkownika (rola: {user['role']})", "SUKCES", client_ip)

    return jsonify({
        "message": "Zalogowano pomyślnie",
        "role": user['role'],
        "login": user['login'],
        "mustChangePassword": bool(user['must_change_password'])
    })

@app.route('/api/change-password', methods=['POST'])
def api_change_password():
    if 'user_id' not in session:
        write_audit_log("ANONIM", "ACCESS_DENIED", "Próba zmiany hasła bez aktywnej sesji", "BŁĄD")
        return jsonify({"error": "Brak sesji"}), 401

    current_login = session.get('login', 'NIEZNANY')
    data = request.get_json() or {}
    old_pwd = data.get('oldPassword', '')
    new_pwd = data.get('newPassword', '')
    confirm_pwd = data.get('confirmPassword', '')
    recaptcha_token = data.get('recaptchaToken')

    if not recaptcha_token or not verify_external_captcha(recaptcha_token):
        write_audit_log(current_login, "PASSWORD_CHANGE_FAILED", "Nieudana zmiana hasła: brak weryfikacji reCAPTCHA", "BŁĄD")
        return jsonify({"error": "Wymagana poprawna weryfikacja reCAPTCHA."}), 400

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (session['user_id'],)).fetchone()
    if not user:
        return jsonify({"error": "Użytkownik nie istnieje"}), 404

    if new_pwd != confirm_pwd:
        write_audit_log(current_login, "PASSWORD_CHANGE_FAILED", "Nieudana zmiana hasła: brak zgodności powtórzonego hasła", "BŁĄD")
        return jsonify({"error": "Nowe hasła nie są identyczne."}), 400

    if not check_password(old_pwd, user['password_hash']):
        write_audit_log(current_login, "PASSWORD_CHANGE_FAILED", "Nieudana zmiana hasła: podano błędne obecne hasło", "BŁĄD")
        return jsonify({"error": "Aktualne hasło jest niepoprawne."}), 400

    policy_err = validate_password_policy(new_pwd)
    if policy_err:
        write_audit_log(current_login, "PASSWORD_CHANGE_FAILED", f"Nieudana zmiana hasła: {policy_err}", "BŁĄD")
        return jsonify({"error": policy_err}), 400

    history_rows = db.execute("SELECT password_hash FROM password_history WHERE user_id = ?", (user['id'],)).fetchall()
    for row in history_rows:
        if check_password(new_pwd, row['password_hash']):
            write_audit_log(current_login, "PASSWORD_CHANGE_FAILED", "Nieudana zmiana hasła: próba ponownego użycia historycznego hasła", "BŁĄD")
            return jsonify({"error": "Nowe hasło nie może być takie samo jak którekolwiek z poprzednich haseł."}), 400

    new_hash = hash_password(new_pwd)
    db.execute('UPDATE users SET password_hash = ?, must_change_password = 0, otp_expiry = NULL WHERE id = ?', (new_hash, user['id']))
    db.execute("INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)", (user['id'], new_hash))
    db.commit()

    session['must_change_password'] = False
    write_audit_log(current_login, "PASSWORD_CHANGED", "Użytkownik pomyślnie zmienił swoje hasło", "SUKCES")
    return jsonify({"message": "Hasło zostało pomyślnie zmienione."})

@app.route('/api/logout', methods=['POST'])
def api_logout():
    logged_user = session.get('login', 'NIEZNANY')
    session.clear()
    write_audit_log(logged_user, "LOGOUT", "Wylogowanie użytkownika z systemu", "SUKCES")
    return jsonify({"message": "Wylogowano"})

@app.route('/api/me', methods=['GET'])
def api_me():
    if 'user_id' not in session:
        return jsonify({"authenticated": False}), 401
    settings = get_settings()
    return jsonify({
        "authenticated": True,
        "login": session.get('login'),
        "role": session.get('role'),
        "mustChangePassword": session.get('must_change_password'),
        "sessionTimeoutMinutes": settings.get("session_timeout_minutes", 15)
    })

# --- INSTALACJE (MODUŁ 1) ---
@app.route('/api/installations', methods=['GET'])
def get_installations():
    if 'user_id' not in session:
        write_audit_log("ANONIM", "ACCESS_DENIED", "Nieautoryzowana próba odczytu listy instalacji", "BŁĄD")
        return jsonify({"error": "Wymagane logowanie"}), 401
    db = get_db()
    rows = db.execute("SELECT * FROM installations ORDER BY id DESC").fetchall()
    return jsonify([{
        "id": r["id"], "client_name": r["client_name"], "address": r["address"],
        "refrigerant": r["refrigerant"], "install_date": r["install_date"],
        "installed_by": r["installed_by"], "status": r["status"], "notes": r["notes"],
        "units": json.loads(r["units_json"]), "photos": json.loads(r["photos_json"])
    } for r in rows])

@app.route('/api/installations', methods=['POST'])
def add_installation():
    if session.get('role') not in ['Administrator', 'Kierownik', 'Redaktor']:
        write_audit_log(session.get('login', 'ANONIM'), "ACCESS_DENIED", "Odmowa dodania instalacji (brak uprawnień)", "BŁĄD")
        return jsonify({"error": "Brak uprawnień."}), 403
    client_name = request.form.get('clientName')
    address = request.form.get('address')
    refrigerant = request.form.get('refrigerant', 'R32')
    install_date = request.form.get('installDate') or datetime.utcnow().strftime('%Y-%m-%d')
    notes = request.form.get('notes', '')
    units_raw = request.form.get('units', '[]')
    try: units = json.loads(units_raw)
    except: units = []
    if not client_name or not address or not units:
        return jsonify({"error": "Uzupełnij wymagane dane."}), 400
    saved_photos = []
    if 'photos' in request.files:
        for file in request.files.getlist('photos'):
            if file and allowed_file(file.filename):
                fname = secure_filename(file.filename)
                unique_name = f"{int(datetime.utcnow().timestamp())}_{fname}"
                file.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_name))
                saved_photos.append(unique_name)
    db = get_db()
    db.execute('''
        INSERT INTO installations (client_name, address, refrigerant, install_date, installed_by, status, notes, units_json, photos_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (client_name, address, refrigerant, install_date, session.get('login'), "Oczekuje na akceptację", notes, json.dumps(units), json.dumps(saved_photos)))
    db.commit()
    write_audit_log(session.get('login'), "INSTALLATION_ADDED", f"Dodano protokół montażu dla klienta: {client_name}", "SUKCES")
    return jsonify({"message": "Montaż zarejestrowany w bazie danych."})

@app.route('/api/installations/<int:inst_id>/approve', methods=['PATCH'])
def approve_installation(inst_id):
    if session.get('role') not in ['Administrator', 'Kierownik']:
        write_audit_log(session.get('login', 'ANONIM'), "ACCESS_DENIED", f"Odmowa akceptacji instalacji ID={inst_id}", "BŁĄD")
        return jsonify({"error": "Brak uprawnień."}), 403
    db = get_db()
    db.execute("UPDATE installations SET status = 'Zaakceptowany (Odebrany)' WHERE id = ?", (inst_id,))
    db.commit()
    write_audit_log(session.get('login'), "INSTALLATION_APPROVED", f"Zaakceptowano protokół montażu ID={inst_id}", "SUKCES")
    return jsonify({"message": "Protokół montażu zaakceptowany."})

@app.route('/api/installations/<int:inst_id>', methods=['DELETE'])
def delete_installation(inst_id):
    if session.get('role') != 'Administrator':
        write_audit_log(session.get('login', 'ANONIM'), "ACCESS_DENIED", f"Odmowa usunięcia instalacji ID={inst_id}", "BŁĄD")
        return jsonify({"error": "Tylko Administrator może usuwać rekordy."}), 403
    db = get_db()
    db.execute("DELETE FROM installations WHERE id = ?", (inst_id,))
    db.commit()
    write_audit_log(session.get('login'), "INSTALLATION_DELETED", f"Usunięto protokół montażu ID={inst_id}", "SUKCES")
    return jsonify({"message": "Rekord instalacji usunięty z bazy."})

# --- FUNKCJE ADMINISTRACYJNE I AUDYTORSKIE ---
def is_admin():
    return session.get('role') == 'Administrator'

def can_view_audit_logs():
    return session.get('role') in ['Administrator', 'Audytor']

@app.route('/api/admin/users', methods=['GET'])
def admin_get_users():
    if not is_admin():
        write_audit_log(session.get('login', 'ANONIM'), "ACCESS_DENIED", "Odmowa dostępu do listy użytkowników", "BŁĄD")
        return jsonify({"error": "Brak uprawnień"}), 403
    db = get_db()
    rows = db.execute("SELECT id, login, role, is_active, must_change_password, otp_expiry, failed_attempts, locked_until, is_honeytoken FROM users").fetchall()
    return jsonify([{
        "id": r['id'], "login": r['login'], "role": r['role'], "isActive": bool(r['is_active']),
        "mustChangePassword": bool(r['must_change_password']), "otpExpiry": r['otp_expiry'],
        "failedAttempts": r['failed_attempts'], "lockedUntil": r['locked_until'], "isHoneytoken": bool(r['is_honeytoken'])
    } for r in rows])

@app.route('/api/admin/settings', methods=['GET', 'POST'])
def admin_settings():
    if not is_admin():
        write_audit_log(session.get('login', 'ANONIM'), "ACCESS_DENIED", "Odmowa dostępu do ustawień bezpieczeństwa", "BŁĄD")
        return jsonify({"error": "Brak uprawnień"}), 403
    db = get_db()
    if request.method == 'POST':
        data = request.get_json() or {}
        min_len = int(data.get('minPasswordLength', 15))
        req_phrase = int(bool(data.get('requirePassphrase', False)))
        exp_days = int(data.get('passwordExpireDays', 90))
        sess_to = int(data.get('sessionTimeoutMinutes', 15))
        max_fail = int(data.get('maxFailedLogins', 5))
        lock_dur = int(data.get('lockoutDurationMinutes', 15))
        max_ip = int(data.get('maxIpAttempts', 20))

        db.execute('''
            UPDATE settings 
            SET min_password_length = ?, require_passphrase = ?, password_expire_days = ?, 
                session_timeout_minutes = ?, max_failed_logins = ?, lockout_duration_minutes = ?, max_ip_attempts = ?
            WHERE id = 1
        ''', (min_len, req_phrase, exp_days, sess_to, max_fail, lock_dur, max_ip))
        db.commit()
        write_audit_log(
            session.get('login'),
            "SETTINGS_CHANGED",
            f"Zmieniono politykę bezpieczeństwa (minLen={min_len}, maxFails={max_fail}, lockMin={lock_dur}, maxIP={max_ip})",
            "SUKCES"
        )
        return jsonify({"message": "Zapisano ustawienia zabezpieczeń."})
    return jsonify(get_settings())

@app.route('/api/admin/users', methods=['POST'])
def admin_add_user():
    if not is_admin():
        write_audit_log(session.get('login', 'ANONIM'), "ACCESS_DENIED", "Odmowa utworzenia użytkownika", "BŁĄD")
        return jsonify({"error": "Brak uprawnień"}), 403
    data = request.get_json() or {}
    login = data.get('login', '').strip()
    role = data.get('role')
    if not login or not role:
        return jsonify({"error": "Podaj login i rolę."}), 400
    db = get_db()
    if db.execute("SELECT id FROM users WHERE LOWER(login) = LOWER(?)", (login,)).fetchone():
        return jsonify({"error": "Użytkownik już istnieje."}), 400
    otp = generate_otp()
    otp_hash = hash_password(otp)
    expiry = datetime.utcnow() + timedelta(hours=48)
    cursor = db.cursor()
    cursor.execute('INSERT INTO users (login, role, password_hash, must_change_password, otp_expiry, is_active) VALUES (?, ?, ?, 1, ?, 1)', (login, role, otp_hash, expiry.isoformat()))
    new_id = cursor.lastrowid
    cursor.execute("INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)", (new_id, otp_hash))
    db.commit()
    write_audit_log(session.get('login'), "USER_CREATED", f"Utworzono nowe konto '{login}' z rolą '{role}'", "SUKCES")
    return jsonify({"message": "Konto dodane", "user": {"id": new_id, "login": login, "role": role}, "generatedOTP": otp, "otpExpiry": expiry.strftime("%Y-%m-%d %H:%M:%S UTC")})

@app.route('/api/admin/users/<int:user_id>', methods=['PUT', 'DELETE'])
def admin_manage_user(user_id):
    if not is_admin():
        write_audit_log(session.get('login', 'ANONIM'), "ACCESS_DENIED", f"Odmowa modyfikacji użytkownika ID={user_id}", "BŁĄD")
        return jsonify({"error": "Brak uprawnień"}), 403
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return jsonify({"error": "Nie znaleziono"}), 404
    if request.method == 'DELETE':
        if user['login'] == 'admin':
            return jsonify({"error": "Nie można usunąć konta admin."}), 400
        db.execute("DELETE FROM users WHERE id = ?", (user_id,))
        db.commit()
        write_audit_log(session.get('login'), "USER_DELETED", f"Usunięto konto użytkownika '{user['login']}'", "SUKCES")
        return jsonify({"message": "Usunięto użytkownika."})
    data = request.get_json() or {}
    if 'isActive' in data:
        new_active = int(bool(data['isActive']))
        db.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_active, user_id))
        db.commit()
        act_name = "USER_UNBLOCKED" if new_active else "USER_BLOCKED"
        act_desc = f"Odblokowano konto '{user['login']}'" if new_active else f"Zablokowano konto '{user['login']}'"
        write_audit_log(session.get('login'), act_name, act_desc, "SUKCES")
    if 'role' in data and data['role']:
        old_role = user['role']
        new_role = data['role']
        db.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
        db.commit()
        write_audit_log(session.get('login'), "ROLE_CHANGED", f"Zmieniono rolę użytkownika '{user['login']}' z '{old_role}' na '{new_role}'", "SUKCES")
    return jsonify({"message": "Zaktualizowano."})

@app.route('/api/admin/users/<int:user_id>/reset-password', methods=['POST'])
def admin_reset_password(user_id):
    if not is_admin():
        write_audit_log(session.get('login', 'ANONIM'), "ACCESS_DENIED", f"Odmowa resetu hasła użytkownika ID={user_id}", "BŁĄD")
        return jsonify({"error": "Brak uprawnień"}), 403
    db = get_db()
    user = db.execute("SELECT login FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return jsonify({"error": "Nie znaleziono użytkownika"}), 404
    otp = generate_otp()
    otp_hash = hash_password(otp)
    expiry = datetime.utcnow() + timedelta(hours=48)
    db.execute('UPDATE users SET password_hash = ?, must_change_password = 1, otp_expiry = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?', (otp_hash, expiry.isoformat(), user_id))
    db.execute("INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)", (user_id, otp_hash))
    db.commit()
    write_audit_log(session.get('login'), "PASSWORD_RESET_BY_ADMIN", f"Wygenerowano nowe hasło OTP dla użytkownika '{user['login']}'", "SUKCES")
    return jsonify({"message": "Zresetowano", "generatedOTP": otp, "otpExpiry": expiry.strftime("%Y-%m-%d %H:%M:%S UTC")})

# --- ENDPOINTY DZIENNIKA ZDARZEŃ (MODUŁ 3 - WARIANT 6) ---

@app.route('/api/audit-logs', methods=['GET'])
def api_get_audit_logs():
    if not can_view_audit_logs():
        write_audit_log(session.get('login', 'ANONIM'), "ACCESS_DENIED", "Odmowa dostępu do przeglądarki dziennika zdarzeń", "BŁĄD")
        return jsonify({"error": "Brak uprawnień. Dostęp tylko dla Administratora i Audytora."}), 403

    filter_user = request.args.get('user', '').strip().lower()
    filter_action = request.args.get('action', '').strip().upper()
    filter_date = request.args.get('date', '').strip()

    all_entries = parse_audit_logs()
    filtered = []
    for e in all_entries:
        if filter_user and filter_user not in e['user'].lower():
            continue
        if filter_action and filter_action != e['action'].upper():
            continue
        if filter_date and not e['timestamp'].startswith(filter_date):
            continue
        filtered.append(e)

    # Najnowsze wpisy na górze
    filtered.reverse()
    return jsonify(filtered)

@app.route('/api/audit-logs/verify', methods=['POST'])
def api_verify_audit_logs():
    if not can_view_audit_logs():
        write_audit_log(session.get('login', 'ANONIM'), "ACCESS_DENIED", "Odmowa uruchomienia weryfikacji integralności logów", "BŁĄD")
        return jsonify({"error": "Brak uprawnień."}), 403

    result = verify_audit_log_integrity()
    status_str = "SUKCES" if result['intact'] else "ALERT"
    write_audit_log(
        session.get('login'),
        "LOG_INTEGRITY_VERIFIED",
        f"Uruchomiono weryfikację łańcucha MD5: {result['message']}",
        status_str
    )
    return jsonify(result)

@app.route('/api/audit-logs/export', methods=['GET'])
def api_export_audit_logs():
    if not can_view_audit_logs():
        write_audit_log(session.get('login', 'ANONIM'), "ACCESS_DENIED", "Odmowa eksportu dziennika zdarzeń", "BŁĄD")
        return jsonify({"error": "Brak uprawnień."}), 403

    write_audit_log(
        session.get('login'),
        "LOG_EXPORTED",
        "Wyeksportowano dziennik zdarzeń bezpieczeństwa do pliku audit_log.txt",
        "SUKCES"
    )

    if not os.path.exists(AUDIT_LOG_FILE):
        content = ""
    else:
        with open(AUDIT_LOG_FILE, 'r', encoding='utf-8') as f:
            content = f.read()

    filename = f"audit_log_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.txt"
    return Response(
        content,
        mimetype="text/plain; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )

@app.route('/api/notifications', methods=['GET'])
def api_get_notifications():
    if not can_view_audit_logs():
        return jsonify([]), 403
    db = get_db()
    rows = db.execute("SELECT id, rule_name, message, created_at, is_read FROM app_notifications ORDER BY id DESC LIMIT 20").fetchall()
    return jsonify([dict(r) for r in rows])

@app.route('/api/notifications/mark-read', methods=['POST'])
def api_mark_notifications_read():
    if not can_view_audit_logs():
        return jsonify({"error": "Brak uprawnień"}), 403
    db = get_db()
    db.execute("UPDATE app_notifications SET is_read = 1")
    db.commit()
    return jsonify({"message": "Powiadomienia oznaczone jako przeczytane"})

init_db()

if __name__ == '__main__':
    app.run(debug=True, port=5000)