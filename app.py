import socket, os, re, hmac, hashlib, smtplib, ssl, secrets, string, time, json
from email.message import EmailMessage
from datetime import datetime, timedelta
from functools import wraps
from flask import jsonify, Flask, render_template, request, redirect, url_for, session, flash, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-me")
db_url = os.environ.get("DATABASE_URL", "sqlite:///local.db")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("RAILWAY_ENVIRONMENT"))
db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(30), unique=True, nullable=False)
    email = db.Column(db.String(254), unique=True, nullable=False)
    pw_hash = db.Column(db.String(255), nullable=False)

class EmailCode(db.Model):
    __tablename__ = "email_code"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), nullable=False, index=True)
    purpose = db.Column(db.String(10), nullable=False)  # register / reset
    code_hash = db.Column(db.String(64), nullable=False)  # 코드 자체는 저장하지 않음
    data = db.Column(db.Text)  # 가입 대기 중인 아이디/비밀번호 해시(JSON)
    expires_at = db.Column(db.DateTime, nullable=False)
    attempts = db.Column(db.Integer, default=0, nullable=False)
    used = db.Column(db.Boolean, default=False, nullable=False)

class Code(db.Model):
    __tablename__ = "pair_code"
    # 발급된 코드는 사용/만료 후에도 삭제하지 않음 -> unique 제약으로 재발급(중복) 불가
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(8), unique=True, nullable=False, index=True)
    host_sid = db.Column(db.String(64), nullable=False)   # 기기(브라우저 세션) 구분. 같은 계정으로 PC/폰 모두 가능
    guest_sid = db.Column(db.String(64))
    used = db.Column(db.Boolean, default=False, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)

class Signal(db.Model):
    __tablename__ = "pair_signal"
    id = db.Column(db.Integer, primary_key=True)
    code_id = db.Column(db.Integer, nullable=False, index=True)
    to_role = db.Column(db.String(5), nullable=False)
    kind = db.Column(db.String(10), nullable=False)
    payload = db.Column(db.Text, nullable=False)

with app.app_context():
    # 옛 회원 테이블(email 또는 username 컬럼이 없거나 복구코드 컬럼이 있는 것)은 삭제하고 새로 만든다 (1회성)
    from sqlalchemy import inspect as _inspect
    _insp = _inspect(db.engine)
    if _insp.has_table("user"):
        _cols = [c["name"] for c in _insp.get_columns("user")]
        if "username" not in _cols or "email" not in _cols or "recovery_hash" in _cols:
            User.__table__.drop(db.engine)
    if _insp.has_table("email_code") and "data" not in [c["name"] for c in _insp.get_columns("email_code")]:
        EmailCode.__table__.drop(db.engine)
    db.create_all()

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]
app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def check_csrf():
    sent = request.form.get("csrf") or request.headers.get("X-CSRF")
    if request.method == "POST" and sent != session.get("csrf"):
        abort(400)

def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if "uid" not in session:
            return redirect(url_for("login"))
        return f(*a, **k)
    return w

@app.route("/")
def index():
    return render_template("index.html", user=session.get("uname"))

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USER_RE = re.compile(r"^[A-Za-z0-9_.\-가-힣]{3,30}$")
AUTH_TTL = 600
_sent = {}
_fails = {}

def too_many(key):
    now = time.time()
    tries = [t for t in _fails.get(key, []) if now - t < 60]
    _fails[key] = tries
    return len(tries) >= 5

def note_fail(key):
    _fails.setdefault(key, []).append(time.time())

def hash_code(email, code):
    return hmac.new(app.config["SECRET_KEY"].encode(), f"{email}:{code}".encode(), hashlib.sha256).hexdigest()

def _ipv4(host, port):
    return socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]

def send_mail_resend(to, code, key):
    import urllib.request
    body = json.dumps({
        "from": os.environ.get("MAIL_FROM", "Screen Mirror <onboarding@resend.dev>"),
        "to": [to],
        "subject": f"[Screen Mirror] 인증코드 {code}",
        "text": f"인증코드: {code}\n\n10분 안에 입력해 주세요. 본인이 요청하지 않았다면 무시하세요.",
    }).encode()
    req = urllib.request.Request("https://api.resend.com/emails", data=body, method="POST", headers={
        "Authorization": f"Bearer {key}", "Content-Type": "application/json", "User-Agent": "screen-mirror/1.0"})
    try:
        urllib.request.urlopen(req, timeout=15).read()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"resend {e.code}: {e.read().decode()[:300]}")

def send_mail(to, code):
    key = os.environ.get("RESEND_API_KEY")
    if key:
        return send_mail_resend(to, code, key)
    host, user, pw = os.environ.get("SMTP_HOST"), os.environ.get("SMTP_USER"), os.environ.get("SMTP_PASSWORD")
    if not (host and user and pw):
        raise RuntimeError("SMTP_HOST / SMTP_USER / SMTP_PASSWORD 환경변수가 설정되지 않았습니다.")
    msg = EmailMessage()
    msg["Subject"] = f"[Screen Mirror] 인증코드 {code}"
    msg["From"] = os.environ.get("SMTP_FROM", user)
    msg["To"] = to
    msg.set_content(f"인증코드: {code}\n\n10분 안에 입력해 주세요. 본인이 요청하지 않았다면 무시하세요.")
    port = int(os.environ.get("SMTP_PORT", "587"))
    ctx = ssl.create_default_context()
    ip = _ipv4(host, port)  # Railway 컨테이너는 IPv6 아웃바운드가 막혀 IPv4로 강제 연결
    if port == 465:
        class S(smtplib.SMTP_SSL):
            def _get_socket(self, h, p, t):
                sock = socket.create_connection((ip, p), t)
                return ctx.wrap_socket(sock, server_hostname=host)
        with S(host, port, context=ctx, timeout=15) as s:
            s.login(user, pw); s.send_message(msg)
    else:
        class S(smtplib.SMTP):
            def _get_socket(self, h, p, t):
                return socket.create_connection((ip, p), t)
        with S(host, port, timeout=15) as s:
            s.starttls(context=ctx); s.login(user, pw); s.send_message(msg)

def send_code(email, purpose, data=None):
    """인증코드를 메일로 보내고 verify 화면으로 보낸다. 실패하면 None."""
    now = time.time()
    if now - _sent.get(email, 0) < 30:
        flash("30초 뒤에 다시 요청해 주세요."); return None
    code = "".join(secrets.choice(string.digits) for _ in range(6))
    try:
        send_mail(email, code)
    except Exception as e:
        app.logger.error("mail send failed to %s: %s", email, e)
        flash("인증 메일을 보내지 못했습니다. 잠시 후 다시 시도해 주세요."); return None
    _sent[email] = now
    EmailCode.query.filter_by(email=email, used=False).update({"used": True})
    db.session.add(EmailCode(email=email, purpose=purpose, code_hash=hash_code(email, code),
                             data=json.dumps(data) if data else None,
                             expires_at=datetime.utcnow() + timedelta(seconds=AUTH_TTL)))
    db.session.commit()
    session["pending_email"] = email
    return redirect(url_for("verify"))

def get_user(name):
    name = name.strip().lower()
    return User.query.filter((db.func.lower(User.username) == name) | (User.email == name)).first()

def login_as(u):
    session.clear()
    session["uid"], session["uname"] = u.id, u.username

def check_pw_fields():
    pw = request.form.get("password", "")
    if len(pw) < 8 or len(pw) > 128:
        flash("비밀번호는 8자 이상 128자 이하로 입력해 주세요."); return None
    if pw != request.form.get("password2", ""):
        flash("비밀번호 확인이 일치하지 않습니다."); return None
    return pw

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        pw = check_pw_fields()
        if not USER_RE.match(name):
            flash("아이디는 3~30자의 한글, 영문, 숫자, _ . - 만 쓸 수 있습니다.")
        elif not EMAIL_RE.match(email) or len(email) > 254:
            flash("올바른 이메일 주소를 입력해 주세요.")
        elif pw is None:
            pass
        elif User.query.filter(db.func.lower(User.username) == name.lower()).first():
            flash("이미 사용 중인 아이디입니다.")
        elif User.query.filter_by(email=email).first():
            flash("이미 가입된 이메일입니다.")
        else:
            r = send_code(email, "register", {"username": name, "pw_hash": generate_password_hash(pw)})
            if r: return r
    return render_template("auth.html", mode="register")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        key = "login:" + name.lower()
        if too_many(key):
            flash("시도가 너무 많습니다. 1분 뒤에 다시 해주세요.")
        else:
            u = get_user(name)
            if u and check_password_hash(u.pw_hash, request.form.get("password", "")):
                login_as(u)
                return redirect(url_for("index"))
            note_fail(key)
            flash("아이디(이메일) 또는 비밀번호가 올바르지 않습니다.")
    return render_template("auth.html", mode="login")

@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not EMAIL_RE.match(email) or len(email) > 254:
            flash("올바른 이메일 주소를 입력해 주세요.")
        elif User.query.filter_by(email=email).first():
            r = send_code(email, "reset")
            if r: return r
        else:
            # 가입 여부를 노출하지 않기 위해 같은 화면으로 보낸다 (코드는 오지 않음)
            session["pending_email"] = email
            return redirect(url_for("verify"))
    return render_template("forgot.html")

@app.route("/verify", methods=["GET", "POST"])
def verify():
    email = session.get("pending_email")
    if not email:
        return redirect(url_for("login"))
    if request.method == "POST":
        code = re.sub(r"\D", "", request.form.get("code", ""))
        row = (EmailCode.query.filter_by(email=email, used=False)
               .order_by(EmailCode.id.desc()).first())
        if not row or row.expires_at < datetime.utcnow() or row.attempts >= 5:
            flash("코드가 만료되었거나 시도 횟수를 넘었습니다. 다시 요청해 주세요.")
            return redirect(url_for("login"))
        row.attempts += 1
        if not hmac.compare_digest(row.code_hash, hash_code(email, code)):
            db.session.commit()
            flash("인증코드가 올바르지 않습니다.")
            return render_template("verify.html", email=email)
        row.used = True
        if row.purpose == "register":
            d = json.loads(row.data)
            if (User.query.filter_by(email=email).first()
                    or User.query.filter(db.func.lower(User.username) == d["username"].lower()).first()):
                db.session.commit()
                flash("이미 가입된 아이디 또는 이메일입니다.")
                return redirect(url_for("register"))
            u = User(username=d["username"], email=email, pw_hash=d["pw_hash"])
            db.session.add(u); db.session.commit()
            login_as(u)
            return redirect(url_for("index"))
        db.session.commit()
        session.clear()
        session["reset_email"] = email  # 이메일 소유 확인됨 -> 새 비밀번호 설정 허용
        return redirect(url_for("reset"))
    return render_template("verify.html", email=email)

@app.route("/reset", methods=["GET", "POST"])
def reset():
    email = session.get("reset_email")
    u = User.query.filter_by(email=email).first() if email else None
    if not u:
        return redirect(url_for("forgot"))
    if request.method == "POST":
        pw = check_pw_fields()
        if pw:
            u.pw_hash = generate_password_hash(pw)
            db.session.commit()
            session.clear()
            flash("비밀번호를 변경했습니다. 새 비밀번호로 로그인해 주세요.")
            return redirect(url_for("login"))
    return render_template("reset.html")

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=session["uname"])

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))

ALPHABET = string.ascii_uppercase + string.digits
CODE_TTL = 300
_fails = {}

def sid():
    if "sid" not in session:
        session["sid"] = secrets.token_hex(16)
    return session["sid"]

def new_code(host_sid):
    for _ in range(50):
        c = "".join(secrets.choice(ALPHABET) for _ in range(8))
        row = Code(code=c, host_sid=host_sid, expires_at=datetime.utcnow() + timedelta(seconds=CODE_TTL))
        db.session.add(row)
        try:
            db.session.commit()
            return row
        except Exception:
            db.session.rollback()  # 이미 쓰인 코드(사용됨 포함)와 겹치면 다시 뽑기
    raise RuntimeError("code generation failed")

@app.route("/connect")
@login_required
def connect():
    return render_template("connect.html", user=session["uname"])

@app.route("/api/code/new", methods=["POST"])
@login_required
def api_code_new():
    row = new_code(sid())
    return jsonify(code=row.code, ttl=CODE_TTL)

@app.route("/api/code/join", methods=["POST"])
@login_required
def api_code_join():
    uid = session["uid"]
    now = time.time()
    tries = [t for t in _fails.get(uid, []) if now - t < 60]
    if len(tries) >= 5:
        return jsonify(error="시도가 너무 많습니다. 1분 뒤에 다시 해주세요."), 429
    c = (request.get_json(silent=True) or {}).get("code", "").upper().replace("-", "").strip()
    # 원자적 업데이트: 아직 안 쓴 코드만 1번 사용 처리
    n = Code.query.filter(Code.code == c, Code.used.is_(False), Code.expires_at > datetime.utcnow(),
                          Code.host_sid != sid()).update({"used": True, "guest_sid": sid()})
    db.session.commit()
    if n != 1:
        tries.append(now); _fails[uid] = tries
        return jsonify(error="잘못되었거나 이미 사용/만료된 코드입니다."), 400
    return jsonify(code=c)

def pair_role(code):
    row = Code.query.filter_by(code=code.upper()).first()
    if not row: abort(404)
    if row.host_sid == sid(): return row, "host"
    if row.guest_sid == sid(): return row, "guest"
    abort(403)

@app.route("/api/pair/<code>/status")
@login_required
def api_status(code):
    row, role = pair_role(code)
    return jsonify(joined=row.used, expired=(not row.used and row.expires_at < datetime.utcnow()))

@app.route("/api/signal/<code>", methods=["GET", "POST"])
@login_required
def api_signal(code):
    row, role = pair_role(code)
    other = "guest" if role == "host" else "host"
    if request.method == "POST":
        d = request.get_json(silent=True) or {}
        if d.get("kind") not in ("offer", "answer", "ice"): abort(400)
        db.session.add(Signal(code_id=row.id, to_role=other, kind=d["kind"], payload=json.dumps(d.get("payload"))[:20000]))
        db.session.commit()
        return jsonify(ok=True)
    after = request.args.get("after", 0, type=int)
    rows = Signal.query.filter(Signal.code_id == row.id, Signal.to_role == role, Signal.id > after).order_by(Signal.id).all()
    return jsonify(items=[dict(id=r.id, kind=r.kind, payload=json.loads(r.payload)) for r in rows])

if __name__ == "__main__":
    app.run(debug=True, port=int(os.environ.get("PORT", 5000)))
