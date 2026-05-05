import sqlite3
import os
import secrets
import hashlib
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, session, send_from_directory
from flask_cors import CORS

app = Flask(__name__, static_folder='.', static_url_path='')
app.secret_key = secrets.token_hex(32)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = False  # set True in production with HTTPS

CORS(app, supports_credentials=True, origins=['http://localhost:5000', 'http://127.0.0.1:5000'])

DB_PATH = os.path.join(os.path.dirname(__file__), 'admin.db')


# ─── DATABASE ────────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS admins (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                fullname  TEXT    NOT NULL,
                email     TEXT    NOT NULL UNIQUE,
                password  TEXT    NOT NULL,
                created_at TEXT   DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS password_resets (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                admin_id   INTEGER NOT NULL,
                token      TEXT    NOT NULL UNIQUE,
                expires_at TEXT    NOT NULL,
                used       INTEGER DEFAULT 0,
                FOREIGN KEY (admin_id) REFERENCES admins(id)
            );

            CREATE TABLE IF NOT EXISTS opportunities (
                id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                admin_id             INTEGER NOT NULL,
                name                 TEXT    NOT NULL,
                duration             TEXT    NOT NULL,
                start_date           TEXT    NOT NULL,
                description          TEXT    NOT NULL,
                skills               TEXT    NOT NULL,
                category             TEXT    NOT NULL,
                future_opportunities TEXT    NOT NULL,
                max_applicants       INTEGER,
                created_at           TEXT    DEFAULT (datetime('now')),
                FOREIGN KEY (admin_id) REFERENCES admins(id)
            );
        """)


init_db()


# ─── HELPERS ────────────────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def current_admin_id():
    return session.get('admin_id')


def row_to_dict(row):
    return dict(row) if row else None


# ─── STATIC FILES ────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return send_from_directory('.', 'admin.html')

@app.route('/admin.css')
def serve_css():
    return send_from_directory('.', 'admin.css')

@app.route('/admin.js')
def serve_js():
    return send_from_directory('.', 'admin.js')


# ─── AUTH ENDPOINTS ──────────────────────────────────────────────────────────

@app.route('/api/signup', methods=['POST'])
def signup():
    data = request.get_json(force=True) or {}
    fullname = (data.get('fullname') or '').strip()
    email    = (data.get('email') or '').strip().lower()
    password = (data.get('password') or '').strip()
    confirm  = (data.get('confirm_password') or '').strip()

    if not fullname or not email or not password:
        return jsonify({'error': 'All fields are required'}), 400
    if len(password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters'}), 400
    if password != confirm:
        return jsonify({'error': 'Passwords do not match'}), 400

    with get_db() as conn:
        existing = conn.execute('SELECT id FROM admins WHERE email = ?', (email,)).fetchone()
        if existing:
            return jsonify({'error': 'An account with this email already exists'}), 409
        conn.execute(
            'INSERT INTO admins (fullname, email, password) VALUES (?, ?, ?)',
            (fullname, email, hash_password(password))
        )

    return jsonify({'message': 'Account created successfully'}), 201


@app.route('/api/login', methods=['POST'])
def login():
    data        = request.get_json(force=True) or {}
    email       = (data.get('email') or '').strip().lower()
    password    = (data.get('password') or '').strip()
    remember_me = bool(data.get('remember_me', False))

    with get_db() as conn:
        admin = conn.execute(
            'SELECT * FROM admins WHERE email = ? AND password = ?',
            (email, hash_password(password))
        ).fetchone()

    if not admin:
        return jsonify({'error': 'Invalid email or password'}), 401

    session.clear()
    session['admin_id'] = admin['id']
    if remember_me:
        # 30-day session
        session.permanent = True
        app.permanent_session_lifetime = timedelta(days=30)
    else:
        session.permanent = False

    return jsonify({'admin': {'id': admin['id'], 'fullname': admin['fullname'], 'email': admin['email']}}), 200


@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'message': 'Logged out'}), 200


@app.route('/api/me', methods=['GET'])
def me():
    admin_id = current_admin_id()
    if not admin_id:
        return jsonify({'error': 'Not authenticated'}), 401
    with get_db() as conn:
        admin = conn.execute('SELECT id, fullname, email FROM admins WHERE id = ?', (admin_id,)).fetchone()
    if not admin:
        session.clear()
        return jsonify({'error': 'Not authenticated'}), 401
    return jsonify({'admin': row_to_dict(admin)}), 200


@app.route('/api/forgot-password', methods=['POST'])
def forgot_password():
    data  = request.get_json(force=True) or {}
    email = (data.get('email') or '').strip().lower()

    # Always return success for privacy
    with get_db() as conn:
        admin = conn.execute('SELECT id FROM admins WHERE email = ?', (email,)).fetchone()
        if admin:
            token      = secrets.token_urlsafe(32)
            expires_at = (datetime.utcnow() + timedelta(hours=1)).isoformat()
            conn.execute(
                'INSERT INTO password_resets (admin_id, token, expires_at) VALUES (?, ?, ?)',
                (admin['id'], token, expires_at)
            )
            reset_link = f'http://localhost:5000/reset-password?token={token}'
            print(f'[PASSWORD RESET] Link for {email}: {reset_link}')  # logged internally

    return jsonify({'message': 'If that email is registered, a reset link has been sent.'}), 200


@app.route('/api/reset-password', methods=['POST'])
def reset_password():
    data     = request.get_json(force=True) or {}
    token    = (data.get('token') or '').strip()
    new_pass = (data.get('password') or '').strip()

    if not token or not new_pass or len(new_pass) < 8:
        return jsonify({'error': 'Invalid request'}), 400

    with get_db() as conn:
        record = conn.execute(
            'SELECT * FROM password_resets WHERE token = ? AND used = 0', (token,)
        ).fetchone()
        if not record:
            return jsonify({'error': 'Invalid or expired reset link'}), 400
        if datetime.utcnow() > datetime.fromisoformat(record['expires_at']):
            return jsonify({'error': 'This reset link has expired'}), 400

        conn.execute('UPDATE admins SET password = ? WHERE id = ?', (hash_password(new_pass), record['admin_id']))
        conn.execute('UPDATE password_resets SET used = 1 WHERE id = ?', (record['id'],))

    return jsonify({'message': 'Password reset successfully'}), 200


# ─── OPPORTUNITY ENDPOINTS ───────────────────────────────────────────────────

VALID_CATEGORIES = {'Technology', 'Business', 'Design', 'Marketing', 'Data Science', 'Other'}


def require_auth():
    """Returns (admin_id, None) or (None, error_response)."""
    admin_id = current_admin_id()
    if not admin_id:
        return None, (jsonify({'error': 'Not authenticated'}), 401)
    return admin_id, None


@app.route('/api/opportunities', methods=['GET'])
def list_opportunities():
    admin_id, err = require_auth()
    if err:
        return err

    with get_db() as conn:
        rows = conn.execute(
            'SELECT * FROM opportunities WHERE admin_id = ? ORDER BY created_at DESC', (admin_id,)
        ).fetchall()

    return jsonify({'opportunities': [row_to_dict(r) for r in rows]}), 200


@app.route('/api/opportunities', methods=['POST'])
def create_opportunity():
    admin_id, err = require_auth()
    if err:
        return err

    data = request.get_json(force=True) or {}

    name         = (data.get('name') or '').strip()
    duration     = (data.get('duration') or '').strip()
    start_date   = (data.get('start_date') or '').strip()
    description  = (data.get('description') or '').strip()
    skills       = (data.get('skills') or '').strip()
    category     = (data.get('category') or '').strip()
    future_opps  = (data.get('future_opportunities') or '').strip()
    max_applicants = data.get('max_applicants')

    if not all([name, duration, start_date, description, skills, category, future_opps]):
        return jsonify({'error': 'All required fields must be filled'}), 400
    if category not in VALID_CATEGORIES:
        return jsonify({'error': 'Invalid category'}), 400

    if max_applicants is not None:
        try:
            max_applicants = int(max_applicants)
        except (ValueError, TypeError):
            max_applicants = None

    with get_db() as conn:
        cursor = conn.execute(
            '''INSERT INTO opportunities
               (admin_id, name, duration, start_date, description, skills, category, future_opportunities, max_applicants)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (admin_id, name, duration, start_date, description, skills, category, future_opps, max_applicants)
        )
        opp_id = cursor.lastrowid
        opp = conn.execute('SELECT * FROM opportunities WHERE id = ?', (opp_id,)).fetchone()

    return jsonify({'opportunity': row_to_dict(opp)}), 201


@app.route('/api/opportunities/<int:opp_id>', methods=['PUT'])
def update_opportunity(opp_id):
    admin_id, err = require_auth()
    if err:
        return err

    with get_db() as conn:
        existing = conn.execute(
            'SELECT * FROM opportunities WHERE id = ? AND admin_id = ?', (opp_id, admin_id)
        ).fetchone()
        if not existing:
            return jsonify({'error': 'Opportunity not found'}), 404

        data = request.get_json(force=True) or {}
        name         = (data.get('name') or '').strip()
        duration     = (data.get('duration') or '').strip()
        start_date   = (data.get('start_date') or '').strip()
        description  = (data.get('description') or '').strip()
        skills       = (data.get('skills') or '').strip()
        category     = (data.get('category') or '').strip()
        future_opps  = (data.get('future_opportunities') or '').strip()
        max_applicants = data.get('max_applicants')

        if not all([name, duration, start_date, description, skills, category, future_opps]):
            return jsonify({'error': 'All required fields must be filled'}), 400
        if category not in VALID_CATEGORIES:
            return jsonify({'error': 'Invalid category'}), 400

        if max_applicants is not None:
            try:
                max_applicants = int(max_applicants)
            except (ValueError, TypeError):
                max_applicants = None

        conn.execute(
            '''UPDATE opportunities SET
               name=?, duration=?, start_date=?, description=?, skills=?,
               category=?, future_opportunities=?, max_applicants=?
               WHERE id=? AND admin_id=?''',
            (name, duration, start_date, description, skills, category, future_opps, max_applicants, opp_id, admin_id)
        )
        opp = conn.execute('SELECT * FROM opportunities WHERE id = ?', (opp_id,)).fetchone()

    return jsonify({'opportunity': row_to_dict(opp)}), 200


@app.route('/api/opportunities/<int:opp_id>', methods=['DELETE'])
def delete_opportunity(opp_id):
    admin_id, err = require_auth()
    if err:
        return err

    with get_db() as conn:
        existing = conn.execute(
            'SELECT id FROM opportunities WHERE id = ? AND admin_id = ?', (opp_id, admin_id)
        ).fetchone()
        if not existing:
            return jsonify({'error': 'Opportunity not found'}), 404
        conn.execute('DELETE FROM opportunities WHERE id = ? AND admin_id = ?', (opp_id, admin_id))

    return jsonify({'message': 'Opportunity deleted'}), 200


# ─── MAIN ────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    print('\n' + '='*50)
    print('  Qatar Foundation Admin Portal')
    print('  Running at: http://localhost:5000')
    print('='*50 + '\n')
    app.run(debug=True, port=5000)
