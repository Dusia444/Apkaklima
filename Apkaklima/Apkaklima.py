import os
import re
import secrets
import string
import json
import sqlite3
from datetime import datetime, timedelta
from flask import Flask, render_template, request, jsonify, session, g
from werkzeug.utils import secure_filename
import bcrypt

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

DB_FILE = os.path.join(app.root_path, 'klima.db')
UPLOAD_FOLDER = os.path.join(app.root_path, 'static', 'uploads')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'webp', 'gif'}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# --- OBSŁUGA POŁĄCZENIA Z BAZĄ DANYCH ---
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

# --- FUNKCJE KRYPTOGRAFICZNE ---
def hash_password(plain_pwd: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_pwd.encode('utf-8'), salt).decode('utf-8')

def check_password(plain_pwd: str, hashed_pwd: str) -> bool:
    return bcrypt.checkpw(plain_pwd.encode('utf-8'), hashed_pwd.encode('utf-8'))

def generate_otp():
    chars = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return ''.join(secrets.choice(chars) for _ in range(12))

# --- INICJALIZACJA BAZY I TABEL ---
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
                session_timeout_minutes INTEGER DEFAULT 15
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
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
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
            cursor.execute("INSERT INTO settings (id, min_password_length, require_passphrase, password_expire_days, session_timeout_minutes) VALUES (1, 15, 0, 90, 15)")

       
        cursor.execute("SELECT COUNT(*) FROM users")
        if cursor.fetchone()[0] == 0:
            admin_pwd = hash_password("TajneHasloAdmina123!")
            std_pwd = hash_password("StandardoweHaslo123!")

            test_users = [
                ('admin', 'Administrator', admin_pwd, 0, None, 1),
                ('kierownik_jan', 'Kierownik', std_pwd, 0, None, 1),
                ('kierownik_anna', 'Kierownik', std_pwd, 0, None, 1),
                ('instalator_piotr', 'Redaktor', std_pwd, 1, None, 1), # hasło do zmiany
                ('instalator_ewa', 'Redaktor', std_pwd, 0, None, 1),
                ('biuro_krzysztof', 'Czytelnik', std_pwd, 0, None, 1),
                ('biuro_monika', 'Czytelnik', std_pwd, 0, None, 1),
                ('biuro_tomasz', 'Czytelnik', std_pwd, 0, None, 0)     # zablokowany 
            ]

            for u in test_users:
                cursor.execute('''
                    INSERT INTO users (login, role, password_hash, must_change_password, otp_expiry, is_active)
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', u)
                uid = cursor.lastrowid
                cursor.execute("INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)", (uid, u[2]))

            sample_units = [
                {"type": "Zewnętrzna (Agregat)", "model": "Daikin RXM35R", "serial": "SN-DKN-88219"},
                {"type": "Wewnętrzna (Salon)", "model": "Daikin FTXM35R", "serial": "SN-DKN-99120"}
            ]
            cursor.execute('''
                INSERT INTO installations (client_name, address, refrigerant, install_date, installed_by, status, notes, units_json, photos_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                "Jan Kowalski", "ul. Kwiatowa 5, Katowice", "R32", "2026-05-12",
                "instalator_piotr", "Zaakceptowany", "Montaż na elewacji, trasa 4m.",
                json.dumps(sample_units), json.dumps([])
            ))

        db.commit()

def get_settings():
    db = get_db()
    row = db.execute("SELECT * FROM settings WHERE id = 1").fetchone()
    return dict(row)

def validate_password_policy(password: str):
    settings = get_settings()
    if len(password) < settings["min_password_length"]:
        return f"Hasło musi mieć co najmniej {settings['min_password_length']} znaków."
    if settings["require_passphrase"]:
        words = [w for w in re.split(r'[\s\-]+', password.strip()) if w]
        if len(words) < 3:
            return "Hasło musi być frazą składającą się z co najmniej 3 słów rozdzielonych spacją lub myślnikiem."
    return None

@app.before_request
def check_session_timeout():
    if 'user_id' in session:
        settings = get_settings()
        last_activity = session.get('last_activity')
        timeout_sec = settings["session_timeout_minutes"] * 60
        now_ts = datetime.utcnow().timestamp()
        if last_activity and (now_ts - last_activity > timeout_sec):
            session.clear()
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
    generic_error = "Login lub hasło niepoprawne"

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE LOWER(login) = LOWER(?)", (login,)).fetchone()
    if not user or not user['is_active']:
        return jsonify({"error": generic_error}), 400

    if user['otp_expiry']:
        expiry_dt = datetime.fromisoformat(user['otp_expiry'])
        if datetime.utcnow() > expiry_dt:
            return jsonify({"error": "Hasło jednorazowe wygasło (ważność: 48h)."}), 400

    if not check_password(password, user['password_hash']):
        return jsonify({"error": generic_error}), 400

    session['user_id'] = user['id']
    session['login'] = user['login']
    session['role'] = user['role']
    session['must_change_password'] = bool(user['must_change_password'])
    session['last_activity'] = datetime.utcnow().timestamp()

    return jsonify({
        "message": "Zalogowano pomyślnie",
        "role": user['role'],
        "login": user['login'],
        "mustChangePassword": bool(user['must_change_password'])
    })

@app.route('/api/logout', methods=['POST'])
def api_logout():
    session.clear()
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
        "sessionTimeoutMinutes": settings["session_timeout_minutes"]
    })

@app.route('/api/change-password', methods=['POST'])
def api_change_password():
    if 'user_id' not in session:
        return jsonify({"error": "Brak sesji"}), 401

    data = request.get_json() or {}
    old_pwd = data.get('oldPassword', '')
    new_pwd = data.get('newPassword', '')
    confirm_pwd = data.get('confirmPassword', '')

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (session['user_id'],)).fetchone()
    if not user:
        return jsonify({"error": "Użytkownik nie istnieje"}), 404

    if new_pwd != confirm_pwd:
        return jsonify({"error": "Nowe hasła nie są identyczne."}), 400

    if not check_password(old_pwd, user['password_hash']):
        return jsonify({"error": "Aktualne hasło jest niepoprawne."}), 400

    policy_err = validate_password_policy(new_pwd)
    if policy_err:
        return jsonify({"error": policy_err}), 400

    history_rows = db.execute("SELECT password_hash FROM password_history WHERE user_id = ?", (user['id'],)).fetchall()
    for row in history_rows:
        if check_password(new_pwd, row['password_hash']):
            return jsonify({"error": "Nowe hasło nie może być takie samo jak którekolwiek z poprzednich haseł."}), 400

    new_hash = hash_password(new_pwd)
    db.execute('''
        UPDATE users 
        SET password_hash = ?, must_change_password = 0, otp_expiry = NULL 
        WHERE id = ?
    ''', (new_hash, user['id']))
    db.execute("INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)", (user['id'], new_hash))
    db.commit()

    session['must_change_password'] = False
    return jsonify({"message": "Hasło zostało pomyślnie zmienione."})



@app.route('/api/installations', methods=['GET'])
def get_installations():
    if 'user_id' not in session:
        return jsonify({"error": "Wymagane logowanie"}), 401
    db = get_db()
    rows = db.execute("SELECT * FROM installations ORDER BY id DESC").fetchall()
    result = []
    for r in rows:
        result.append({
            "id": r["id"],
            "client_name": r["client_name"],
            "address": r["address"],
            "refrigerant": r["refrigerant"],
            "install_date": r["install_date"],
            "installed_by": r["installed_by"],
            "status": r["status"],
            "notes": r["notes"],
            "units": json.loads(r["units_json"]),
            "photos": json.loads(r["photos_json"])
        })
    return jsonify(result)

@app.route('/api/installations', methods=['POST'])
def add_installation():
  
    if session.get('role') not in ['Administrator', 'Kierownik', 'Redaktor']:
        return jsonify({"error": "Brak uprawnień do rejestracji montażu (wymagana rola Instalator/Kierownik/Admin)."}), 403

    client_name = request.form.get('clientName')
    address = request.form.get('address')
    refrigerant = request.form.get('refrigerant', 'R32')
    install_date = request.form.get('installDate') or datetime.utcnow().strftime('%Y-%m-%d')
    notes = request.form.get('notes', '')
    units_raw = request.form.get('units', '[]')

    try:
        units = json.loads(units_raw)
    except:
        units = []

    if not client_name or not address:
        return jsonify({"error": "Uzupełnij klienta/obiekt i adres montażu."}), 400
    if not units or len(units) == 0:
        return jsonify({"error": "Dodaj co najmniej jedną jednostkę klimatyzacji."}), 400

    saved_photos = []
    if 'photos' in request.files:
        files = request.files.getlist('photos')
        for file in files:
            if file and allowed_file(file.filename):
                fname = secure_filename(file.filename)
                unique_name = f"{int(datetime.utcnow().timestamp())}_{fname}"
                file.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_name))
                saved_photos.append(unique_name)

    db = get_db()
    db.execute('''
        INSERT INTO installations (client_name, address, refrigerant, install_date, installed_by, status, notes, units_json, photos_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        client_name, address, refrigerant, install_date, session.get('login'),
        "Oczekuje na akceptację", notes, json.dumps(units), json.dumps(saved_photos)
    ))
    db.commit()

    return jsonify({"message": "Montaż zarejestrowany w bazie danych."})

@app.route('/api/installations/<int:inst_id>/approve', methods=['PATCH'])
def approve_installation(inst_id):
    if session.get('role') not in ['Administrator', 'Kierownik']:
        return jsonify({"error": "Tylko Kierownik lub Administrator może zatwierdzić protokół montażu."}), 403

    db = get_db()
    db.execute("UPDATE installations SET status = 'Zaakceptowany (Odebrany)' WHERE id = ?", (inst_id,))
    db.commit()
    return jsonify({"message": "Protokół montażu zaakceptowany."})

@app.route('/api/installations/<int:inst_id>', methods=['DELETE'])
def delete_installation(inst_id):
    if session.get('role') != 'Administrator':
        return jsonify({"error": "Tylko Administrator może usuwać rekordy."}), 403

    db = get_db()
    db.execute("DELETE FROM installations WHERE id = ?", (inst_id,))
    db.commit()
    return jsonify({"message": "Rekord instalacji usunięty z bazy."})

# Panel Admin
def is_admin():
    return session.get('role') == 'Administrator'

@app.route('/api/admin/users', methods=['GET'])
def admin_get_users():
    if not is_admin(): return jsonify({"error": "Brak uprawnień"}), 403
    db = get_db()
    rows = db.execute("SELECT id, login, role, is_active, must_change_password, otp_expiry FROM users").fetchall()
    return jsonify([{
        "id": r['id'],
        "login": r['login'],
        "role": r['role'],
        "isActive": bool(r['is_active']),
        "mustChangePassword": bool(r['must_change_password']),
        "otpExpiry": r['otp_expiry']
    } for r in rows])

@app.route('/api/admin/users', methods=['POST'])
def admin_add_user():
    if not is_admin(): return jsonify({"error": "Brak uprawnień"}), 403
    data = request.get_json() or {}
    login = data.get('login', '').strip()
    role = data.get('role')

    if not login or not role:
        return jsonify({"error": "Podaj login i rolę."}), 400

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE LOWER(login) = LOWER(?)", (login,)).fetchone()
    if existing:
        return jsonify({"error": "Użytkownik już istnieje."}), 400

    otp = generate_otp()
    otp_hash = hash_password(otp)
    expiry = datetime.utcnow() + timedelta(hours=48)
    expiry_str = expiry.isoformat()

    cursor = db.cursor()
    cursor.execute('''
        INSERT INTO users (login, role, password_hash, must_change_password, otp_expiry, is_active)
        VALUES (?, ?, ?, 1, ?, 1)
    ''', (login, role, otp_hash, expiry_str))
    new_id = cursor.lastrowid
    cursor.execute("INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)", (new_id, otp_hash))
    db.commit()

    return jsonify({
        "message": "Użytkownik utworzony w bazie.",
        "user": {"id": new_id, "login": login, "role": role},
        "generatedOTP": otp,
        "otpExpiry": expiry.strftime("%Y-%m-%d %H:%M:%S UTC")
    })

@app.route('/api/admin/users/<int:user_id>', methods=['PUT'])
def admin_update_user(user_id):
    if not is_admin(): return jsonify({"error": "Brak uprawnień"}), 403
    data = request.get_json() or {}
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user: return jsonify({"error": "Nie znaleziono użytkownika"}), 404

    if user['login'] == 'admin' and data.get('isActive') is False:
        return jsonify({"error": "Nie można zablokować administratora."}), 400

    if 'isActive' in data:
        db.execute("UPDATE users SET is_active = ? WHERE id = ?", (int(bool(data['isActive'])), user_id))
    if 'role' in data:
        db.execute("UPDATE users SET role = ? WHERE id = ?", (data['role'], user_id))
    db.commit()
    return jsonify({"message": "Zaktualizowano użytkownika w bazie."})

@app.route('/api/admin/users/<int:user_id>/reset-password', methods=['POST'])
def admin_reset_password(user_id):
    if not is_admin(): return jsonify({"error": "Brak uprawnień"}), 403
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user: return jsonify({"error": "Nie znaleziono użytkownika"}), 404

    otp = generate_otp()
    otp_hash = hash_password(otp)
    expiry = datetime.utcnow() + timedelta(hours=48)
    expiry_str = expiry.isoformat()

    db.execute('''
        UPDATE users 
        SET password_hash = ?, must_change_password = 1, otp_expiry = ? 
        WHERE id = ?
    ''', (otp_hash, expiry_str, user_id))
    db.execute("INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)", (user_id, otp_hash))
    db.commit()

    return jsonify({
        "message": "Hasło zresetowane w bazie.",
        "generatedOTP": otp,
        "otpExpiry": expiry.strftime("%Y-%m-%d %H:%M:%S UTC")
    })

@app.route('/api/admin/users/<int:user_id>', methods=['DELETE'])
def admin_delete_user(user_id):
    if not is_admin(): return jsonify({"error": "Brak uprawnień"}), 403
    db = get_db()
    user = db.execute("SELECT login FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user: return jsonify({"error": "Nie znaleziono użytkownika"}), 404
    if user['login'] == 'admin': return jsonify({"error": "Nie można usunąć głównego administratora."}), 400

    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    return jsonify({"message": "Użytkownik usunięty z bazy."})

@app.route('/api/admin/settings', methods=['GET', 'POST'])
def admin_settings():
    if not is_admin(): return jsonify({"error": "Brak uprawnień"}), 403
    db = get_db()
    if request.method == 'POST':
        data = request.get_json() or {}
        min_len = int(data.get('minPasswordLength', 15))
        req_phrase = int(bool(data.get('requirePassphrase', False)))
        exp_days = int(data.get('passwordExpireDays', 90))
        sess_timeout = int(data.get('sessionTimeoutMinutes', 15))

        db.execute('''
            UPDATE settings 
            SET min_password_length = ?, require_passphrase = ?, password_expire_days = ?, session_timeout_minutes = ?
            WHERE id = 1
        ''', (min_len, req_phrase, exp_days, sess_timeout))
        db.commit()
        return jsonify({"message": "Zapisano ustawienia w bazie"})
    
    settings = get_settings()
    return jsonify({
        "min_password_length": settings["min_password_length"],
        "require_passphrase": bool(settings["require_passphrase"]),
        "password_expire_days": settings["password_expire_days"],
        "session_timeout_minutes": settings["session_timeout_minutes"]
    })

init_db()

if __name__ == '__main__':
    app.run(debug=True, port=5000)
