"""
Phishing Website Detection System - Flask Backend
"""

from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash
import joblib
import os
import json
import re
import hashlib
import secrets
from urllib.parse import urlparse
from feature_extractor import extract_features_from_url, FEATURE_NAMES

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)   # session signing key

# ── Simple user store (file-based, no DB required) ────────────────────────────
USERS_FILE = os.path.join('data', 'users.json')

def _load_users() -> dict:
    if os.path.exists(USERS_FILE):
        try:
            with open(USERS_FILE, 'r') as f:
                return json.load(f)
        except Exception:
            pass
    return {}

def _save_users(users: dict):
    os.makedirs('data', exist_ok=True)
    with open(USERS_FILE, 'w') as f:
        json.dump(users, f, indent=2)

def _hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def _seed_demo_user():
    """Create a demo account on first run."""
    users = _load_users()
    if 'demo' not in users:
        users['demo'] = {
            'password': _hash_password('demo123'),
            'email': 'demo@phishguard.ai',
            'name': 'Demo User',
        }
        _save_users(users)

_seed_demo_user()


# ── Auth helpers ──────────────────────────────────────────────────────────────
def logged_in() -> bool:
    return 'username' in session

def current_user() -> str:
    return session.get('username', '')

def current_name() -> str:
    users = _load_users()
    u = users.get(current_user(), {})
    return u.get('name', current_user())


# ── Load model ────────────────────────────────────────────────────────────────
MODEL_PATH = os.path.join('models', 'phishing_model.pkl')
model = None

def load_model():
    global model
    if os.path.exists(MODEL_PATH):
        model = joblib.load(MODEL_PATH)
        print("[INFO] Model loaded successfully.")
    else:
        print("[WARNING] Model not found. Run train_model.py first.")

load_model()


# ── Helpers ───────────────────────────────────────────────────────────────────
def is_valid_url(url: str) -> bool:
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except Exception:
        return False


def get_risk_level(probability: float) -> dict:
    if probability >= 0.80:
        return {"level": "High",   "color": "#e74c3c", "icon": "🚨"}
    elif probability >= 0.50:
        return {"level": "Medium", "color": "#f39c12", "icon": "⚠️"}
    elif probability >= 0.30:
        return {"level": "Low",    "color": "#f1c40f", "icon": "⚡"}
    else:
        return {"level": "Safe",   "color": "#27ae60", "icon": "✅"}


def get_feature_insights(features: list) -> list:
    insights = []
    f = dict(zip(FEATURE_NAMES, features))

    if f['url_length'] > 75:
        insights.append({"type": "warning", "text": f"URL is unusually long ({f['url_length']} characters)"})
    if f['has_https'] == 0:
        insights.append({"type": "danger",  "text": "URL does not use HTTPS (insecure connection)"})
    if f['has_ip_address'] == 1:
        insights.append({"type": "danger",  "text": "Domain is an IP address — a common phishing tactic"})
    if f['has_at_symbol'] == 1:
        insights.append({"type": "danger",  "text": "URL contains @ symbol (browser ignores everything before it)"})
    if f['has_double_slash'] == 1:
        insights.append({"type": "warning", "text": "URL contains double slash — may indicate a redirect attack"})
    if f['subdomain_count'] >= 3:
        insights.append({"type": "warning", "text": f"Excessive subdomains detected ({int(f['subdomain_count'])})"})
    if f['has_suspicious_words'] == 1:
        insights.append({"type": "warning", "text": "URL contains suspicious keywords (login, verify, secure, etc.)"})
    if f['shortening_service'] == 1:
        insights.append({"type": "warning", "text": "URL uses a link-shortening service — destination is hidden"})
    if f['has_port'] == 1:
        insights.append({"type": "warning", "text": "URL contains a non-standard port number"})
    if f['has_encoded_chars'] == 1:
        insights.append({"type": "warning", "text": "URL contains encoded characters (e.g. %20)"})
    if f['dot_count'] > 5:
        insights.append({"type": "warning", "text": f"Unusually high dot count in URL ({int(f['dot_count'])})"})
    if f['has_dash'] == 1:
        insights.append({"type": "info",    "text": "Domain contains a dash — sometimes used to mimic real brands"})
    if f['has_https'] == 1 and f['has_ip_address'] == 0 and f['has_at_symbol'] == 0:
        insights.append({"type": "safe",    "text": "HTTPS is active and no IP-based domain detected"})

    return insights


# ══════════════════════════════════════════════════════════════════════════════
# Auth Routes
# ══════════════════════════════════════════════════════════════════════════════
@app.route('/login', methods=['GET', 'POST'])
def login():
    if logged_in():
        return redirect(url_for('index'))

    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')

        if not username or not password:
            error = 'Please fill in all fields.'
        else:
            users = _load_users()
            user  = users.get(username)
            if user and user['password'] == _hash_password(password):
                session.permanent = True
                session['username'] = username
                return redirect(url_for('index'))
            else:
                error = 'Invalid username or password.'

    return render_template('login.html', error=error)


@app.route('/register', methods=['GET', 'POST'])
def register():
    if logged_in():
        return redirect(url_for('index'))

    error   = None
    success = None

    if request.method == 'POST':
        name     = request.form.get('name',     '').strip()
        username = request.form.get('username', '').strip().lower()
        email    = request.form.get('email',    '').strip().lower()
        password = request.form.get('password', '')
        confirm  = request.form.get('confirm',  '')

        if not all([name, username, email, password, confirm]):
            error = 'Please fill in all fields.'
        elif len(username) < 3:
            error = 'Username must be at least 3 characters.'
        elif not re.match(r'^[a-z0-9_]+$', username):
            error = 'Username may only contain letters, numbers, and underscores.'
        elif not re.match(r'^[^@]+@[^@]+\.[^@]+$', email):
            error = 'Please enter a valid email address.'
        elif len(password) < 6:
            error = 'Password must be at least 6 characters.'
        elif password != confirm:
            error = 'Passwords do not match.'
        else:
            users = _load_users()
            if username in users:
                error = 'Username is already taken.'
            elif any(u.get('email') == email for u in users.values()):
                error = 'An account with that email already exists.'
            else:
                users[username] = {
                    'password': _hash_password(password),
                    'email':    email,
                    'name':     name,
                }
                _save_users(users)
                success = 'Account created! You can now log in.'

    return render_template('register.html', error=error, success=success)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ══════════════════════════════════════════════════════════════════════════════
# Main App Routes  (login required)
# ══════════════════════════════════════════════════════════════════════════════
@app.route('/')
def index():
    if not logged_in():
        return redirect(url_for('login'))
    return render_template('index.html', username=current_user(), user_name=current_name())


@app.route('/predict', methods=['POST'])
def predict():
    if not logged_in():
        return jsonify({'success': False, 'error': 'Not authenticated.'}), 401

    if model is None:
        return jsonify({'success': False, 'error': 'Model not loaded. Please run train_model.py first.'}), 503

    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({'success': False, 'error': 'No URL provided.'}), 400

    url = data['url'].strip()
    if not url:
        return jsonify({'success': False, 'error': 'URL cannot be empty.'}), 400
    if not is_valid_url(url):
        return jsonify({'success': False, 'error': 'Invalid URL format.'}), 400

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        features       = extract_features_from_url(url)
        features_2d    = [features]
        prediction     = model.predict(features_2d)[0]
        probabilities  = model.predict_proba(features_2d)[0]
        phishing_prob  = float(probabilities[1])
        legit_prob     = float(probabilities[0])
        risk           = get_risk_level(phishing_prob)
        insights       = get_feature_insights(features)
        feature_details = [
            {"name": name.replace('_', ' ').title(), "value": round(float(val), 4)}
            for name, val in zip(FEATURE_NAMES, features)
        ]
        return jsonify({
            'success':                True,
            'url':                    url,
            'prediction':             'Phishing' if prediction == 1 else 'Legitimate',
            'is_phishing':            bool(prediction == 1),
            'phishing_probability':   round(phishing_prob * 100, 2),
            'legitimate_probability': round(legit_prob * 100, 2),
            'confidence':             round(max(phishing_prob, legit_prob) * 100, 2),
            'risk_level':             risk['level'],
            'risk_color':             risk['color'],
            'risk_icon':              risk['icon'],
            'insights':               insights,
            'features':               feature_details,
        })
    except Exception as e:
        return jsonify({'success': False, 'error': f'Analysis failed: {str(e)}'}), 500


@app.route('/bulk_predict', methods=['POST'])
def bulk_predict():
    if not logged_in():
        return jsonify({'success': False, 'error': 'Not authenticated.'}), 401

    if model is None:
        return jsonify({'success': False, 'error': 'Model not loaded.'}), 503

    data = request.get_json()
    if not data or 'urls' not in data:
        return jsonify({'success': False, 'error': 'No URLs provided.'}), 400

    urls = data['urls']
    if not isinstance(urls, list) or len(urls) == 0:
        return jsonify({'success': False, 'error': 'URLs must be a non-empty list.'}), 400
    if len(urls) > 50:
        return jsonify({'success': False, 'error': 'Maximum 50 URLs allowed per bulk scan.'}), 400

    results = []
    for raw_url in urls:
        url   = raw_url.strip()
        entry = {'url': url, 'success': False}
        if not url:
            continue
        if not is_valid_url(url):
            entry['error'] = 'Invalid URL format'
            results.append(entry)
            continue
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        try:
            features      = extract_features_from_url(url)
            prediction    = model.predict([features])[0]
            probabilities = model.predict_proba([features])[0]
            phishing_prob = float(probabilities[1])
            legit_prob    = float(probabilities[0])
            risk          = get_risk_level(phishing_prob)
            entry.update({
                'success':                True,
                'url':                    url,
                'prediction':             'Phishing' if prediction == 1 else 'Legitimate',
                'is_phishing':            bool(prediction == 1),
                'phishing_probability':   round(phishing_prob * 100, 2),
                'legitimate_probability': round(legit_prob * 100, 2),
                'confidence':             round(max(phishing_prob, legit_prob) * 100, 2),
                'risk_level':             risk['level'],
                'risk_color':             risk['color'],
                'risk_icon':              risk['icon'],
            })
        except Exception as e:
            entry['error'] = f'Analysis failed: {str(e)}'
        results.append(entry)

    phishing_count = sum(1 for r in results if r.get('is_phishing'))
    legit_count    = sum(1 for r in results if r.get('success') and not r.get('is_phishing'))
    error_count    = sum(1 for r in results if not r.get('success'))

    return jsonify({
        'success': True,
        'results': results,
        'summary': {'total': len(results), 'phishing': phishing_count,
                    'legit': legit_count, 'errors': error_count},
    })


@app.route('/how-it-works')
def how_it_works():
    if not logged_in():
        return redirect(url_for('login'))
    return render_template('howto.html', username=current_user(), user_name=current_name())


@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'ok', 'model_loaded': model is not None})


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
