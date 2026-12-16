import os, sqlite3, hashlib, secrets, csv, io, re
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, Response

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get('DATABASE_PATH', os.path.join(BASE, 'votes.db'))
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE','0') == '1')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', '')

JUNIOR = [
    {'name':'Mr. Foreigner','image':'junior-1.jpg'},
    {'name':'4KT Lil God Kid','image':'junior-2.jpg'},
    {'name':'4KT Crespo','image':'junior-3.jpg'},
    {'name':'Mr. Pocolee','image':'junior-4.jpg'},
]
SENIOR = [
    {'name':'FBG Maneski','image':'senior-1.jpg'},
    {'name':'Mr Siaw','image':'senior-2.jpg.jpg.jpg'},
    {'name':'38 Okesse Wan','image':'senior-3.jpg'},
    {'name':'Real King Dave','image':'senior-4.jpg'},
    {'name':'Trap God Cliff 800','image':'senior-5.jpg'},
    {'name':'Eric More','image':'senior-6.jpg'},
    {'name':'38 Young Carter','image':'senior-7.jpg'},
    {'name':'SamB','image':'senior-8.jpg.jpg'},
]
CATEGORIES = {'junior': JUNIOR, 'senior': SENIOR}

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.executescript('''
        CREATE TABLE IF NOT EXISTS votes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            nominee TEXT NOT NULL,
            phone_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(category, phone_hash)
        );
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, ip_hash TEXT NOT NULL, created_at TEXT NOT NULL);
        INSERT OR IGNORE INTO settings(key,value) VALUES('voting_open','0');
        ''')

VOTING_DEADLINE = datetime(2026, 12, 28, 0, 0, tzinfo=ZoneInfo('Africa/Accra'))

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def voting_deadline_passed():
    return datetime.now(ZoneInfo('Africa/Accra')) >= VOTING_DEADLINE
def digest(value): return hashlib.sha256((app.secret_key + value).encode()).hexdigest()
def voting_open():
    # The deadline is enforced server-side, even if the admin left voting open.
    if voting_deadline_passed():
        return False
    with db() as con:
        row=con.execute("SELECT value FROM settings WHERE key='voting_open'").fetchone()
        return bool(row and row['value']=='1')
def csrf_token():
    if 'csrf' not in session: session['csrf']=secrets.token_urlsafe(24)
    return session['csrf']
app.jinja_env.globals['csrf_token'] = csrf_token

def require_csrf():
    return secrets.compare_digest(session.get('csrf',''), request.form.get('csrf',''))

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get('admin'):
            return redirect(url_for('admin_login'))
        return fn(*args, **kwargs)
    return wrapper

@app.get('/')
def home():
    return render_template('index.html', junior=JUNIOR, senior=SENIOR, voting_open=voting_open())

@app.post('/vote')
def vote():
    if not require_csrf():
        flash('Your session expired. Please refresh the page and try again.', 'error')
        return redirect(url_for('home')+'#nominees')
    if not voting_open():
        flash('Voting is currently closed. Please check back later.', 'error')
        return redirect(url_for('home')+'#nominees')
    category=request.form.get('category','').lower()
    nominee=request.form.get('nominee','').strip()
    phone=re.sub(r'[\s()-]','',request.form.get('phone',''))
    if category not in CATEGORIES or nominee not in [x['name'] for x in CATEGORIES.get(category,[])]:
        flash('Please select a valid nominee and category.', 'error')
        return redirect(url_for('home')+'#nominees')
    # Accept common Ghana local and international mobile formats.
    if not re.fullmatch(r'(?:\+233|233|0)\d{9}', phone):
        flash('Enter a valid Ghana phone number, for example 0241234567.', 'error')
        return redirect(url_for('home')+'#nominees')
    normalized='0'+phone[-9:]
    ip_hash=digest(request.remote_addr or 'unknown')
    with db() as con:
        recent=con.execute("SELECT COUNT(*) n FROM attempts WHERE ip_hash=? AND created_at > datetime('now','-10 minutes')",(ip_hash,)).fetchone()['n']
        if recent >= 30:
            flash('Too many attempts from this connection. Please try again later.', 'error')
            return redirect(url_for('home')+'#nominees')
        con.execute('INSERT INTO attempts(ip_hash,created_at) VALUES(?,?)',(ip_hash,now()))
        try:
            con.execute('INSERT INTO votes(category,nominee,phone_hash,created_at) VALUES(?,?,?,?)',(category,nominee,digest(normalized),now()))
            flash('Your vote has been recorded. Thank you for supporting the nominees!', 'success')
        except sqlite3.IntegrityError:
            flash('A vote has already been recorded for this phone number in this category.', 'error')
    return redirect(url_for('home')+'#nominees')

@app.get('/admin')
@admin_required
def admin():
    with db() as con:
        results={cat: con.execute('SELECT nominee, COUNT(*) votes FROM votes WHERE category=? GROUP BY nominee ORDER BY votes DESC, nominee',(cat,)).fetchall() for cat in CATEGORIES}
        totals={cat:sum(r['votes'] for r in results[cat]) for cat in CATEGORIES}
        total=sum(totals.values())
        recent=con.execute('SELECT category,nominee,created_at FROM votes ORDER BY id DESC LIMIT 30').fetchall()
    return render_template('admin.html',results=results,totals=totals,total=total,recent=recent,is_open=voting_open(),deadline='28 December 2026, 12:00 AM (Ghana time)',deadline_passed=voting_deadline_passed())

@app.route('/admin/login', methods=['GET','POST'])
def admin_login():
    if request.method=='POST':
        if not require_csrf():
            flash('Session expired. Try again.','error')
        elif not ADMIN_PASSWORD:
            flash('Admin password is not configured on the server. Set ADMIN_PASSWORD before deployment.','error')
        elif secrets.compare_digest(request.form.get('password',''),ADMIN_PASSWORD):
            session.clear(); session['admin']=True; session['csrf']=secrets.token_urlsafe(24)
            return redirect(url_for('admin'))
        else: flash('Incorrect password.','error')
    return render_template('login.html')

@app.post('/admin/toggle')
@admin_required
def toggle_voting():
    if not require_csrf(): return redirect(url_for('admin'))
    if voting_deadline_passed():
        with db() as con: con.execute("UPDATE settings SET value='0' WHERE key='voting_open'")
        flash('The voting deadline has passed. Voting cannot be reopened.','error')
        return redirect(url_for('admin'))
    new='0' if voting_open() else '1'
    with db() as con: con.execute("UPDATE settings SET value=? WHERE key='voting_open'",(new,))
    flash('Voting is now '+('OPEN.' if new=='1' else 'CLOSED.'),'success')
    return redirect(url_for('admin'))

@app.get('/admin/export.csv')
@admin_required
def export_csv():
    out=io.StringIO(); writer=csv.writer(out); writer.writerow(['Category','Nominee','Votes'])
    with db() as con:
        for cat in CATEGORIES:
            rows=con.execute('SELECT nominee,COUNT(*) votes FROM votes WHERE category=? GROUP BY nominee ORDER BY votes DESC',(cat,)).fetchall()
            for row in rows: writer.writerow([cat.title(),row['nominee'],row['votes']])
    return Response('\ufeff'+out.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=kicks-down-voting-results.csv'})

@app.post('/admin/logout')
@admin_required
def logout():
    session.clear(); return redirect(url_for('home'))

@app.get('/health')
def health(): return jsonify(status='ok',voting_open=voting_open())

init_db()
if __name__=='__main__':
    app.run(host='0.0.0.0',port=int(os.environ.get('PORT',5000)),debug=False)
