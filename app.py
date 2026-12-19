import os, re, hmac, hashlib, smtplib, ssl, secrets, string, time, json
from email.message import EmailMessage
from datetime import datetime, timedelta
from functools import wraps
from flask import jsonify, Flask, render_template, request, redirect, url_for, session, flash, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet, InvalidToken
import base64

app = Flask(__name__)
_sk = os.environ.get("SECRET_KEY")
if not _sk and os.environ.get("RAILWAY_ENVIRONMENT"):
    raise RuntimeError("SECRET_KEY 환경변수가 필요합니다 (개인정보 암호화 키).")
app.config["SECRET_KEY"] = _sk or "dev-only-change-me"

def _key(label):
    return hashlib.sha256(f"{label}:{app.config['SECRET_KEY']}".encode()).digest()
_fernet = Fernet(base64.urlsafe_b64encode(_key("enc")))
def enc(v): return _fernet.encrypt(v.encode()).decode()
def dec(v): return _fernet.decrypt(v.encode()).decode()
def lookup(v): return hmac.new(_key("lookup"), v.strip().lower().encode(), hashlib.sha256).hexdigest()
db_url = os.environ.get("DATABASE_URL", "sqlite:///local.db")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("RAILWAY_ENVIRONMENT"))
db = SQLAlchemy(app)

class User(db.Model):
    # 이메일/아이디/이름은 암호화(Fernet)해 저장, 조회용은 HMAC 해시, 비밀번호는 단방향 해시
    id = db.Column(db.Integer, primary_key=True)
    email_hash = db.Column(db.String(64), unique=True, nullable=False)
    email_enc = db.Column(db.Text, nullable=False)
    username_hash = db.Column(db.String(64), unique=True, nullable=False)
    username_enc = db.Column(db.Text, nullable=False)
    name_enc = db.Column(db.Text, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

class EmailCode(db.Model):
    __tablename__ = "email_code"
    id = db.Column(db.Integer, primary_key=True)
    email_hash = db.Column(db.String(64), nullable=False, index=True)
    purpose = db.Column(db.String(10), nullable=False)  # register / findid / reset
    code_hash = db.Column(db.String(64), nullable=False)  # 코드 자체는 저장하지 않음
    pending = db.Column(db.Text)  # 가입 대기 정보(이미 암호화/해시된 값)
    user_id = db.Column(db.Integer)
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
    # 옛 스키마(암호화 컬럼 없음)의 회원/인증 테이블은 요청에 따라 삭제하고 새로 만든다 (1회성)
    from sqlalchemy import inspect as _inspect
    _insp = _inspect(db.engine)
    for _m, _col in ((User, "username_hash"), (EmailCode, "pending")):
        if _insp.has_table(_m.__tablename__) and _col not in [c["name"] for c in _insp.get_columns(_m.__tablename__)]:
            _m.__table__.drop(db.engine)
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
USER_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
AUTH_TTL = 600
_sent = {}
_login_fails = {}

def hash_code(email_h, code):
    return hmac.new(_key("otp"), f"{email_h}:{code}".encode(), hashlib.sha256).hexdigest()

def send_mail(to, code, purpose):
    host, user, pw = os.environ.get("SMTP_HOST"), os.environ.get("SMTP_USER"), os.environ.get("SMTP_PASSWORD")
    if not (host and user and pw):
        raise RuntimeError("SMTP_HOST / SMTP_USER / SMTP_PASSWORD 환경변수가 설정되지 않았습니다.")
    what = {"register": "회원가입", "findid": "아이디 찾기", "reset": "비밀번호 재설정"}[purpose]
    msg = EmailMessage()
    msg["Subject"] = f"[Screen Mirror] {what} 인증코드 {code}"
    msg["From"] = os.environ.get("SMTP_FROM", user)
    msg["To"] = to
    msg.set_content(f"{what} 인증코드: {code}\n\n10분 안에 입력해 주세요. 본인이 요청하지 않았다면 무시하세요.")
    port = int(os.environ.get("SMTP_PORT", "587"))
    ctx = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(host, port, context=ctx, timeout=15) as s:
            s.login(user, pw); s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=15) as s:
            s.starttls(context=ctx); s.login(user, pw); s.send_message(msg)

def issue_code(email, purpose, pending=None, user=None):
    """인증코드를 만들어 메일로 보내고 /verify 로 보낸다. 실패하면 None."""
    eh = lookup(email)
    now = time.time()
    if now - _sent.get(eh, 0) < 30:
        flash("30초 뒤에 다시 요청해 주세요."); return None
    code = "".join(secrets.choice(string.digits) for _ in range(6))
    if user is not None or purpose == "register":
        try:
            send_mail(email, code, purpose)
        except Exception as e:
            app.logger.error("mail send failed: %s", e)
            flash("인증 메일을 보내지 못했습니다. 잠시 후 다시 시도해 주세요."); return None
    # 가입되지 않은 이메일이어도 같은 화면으로 보내 가입 여부가 드러나지 않게 한다 (메일은 안 보냄)
    _sent[eh] = now
    EmailCode.query.filter_by(email_hash=eh, used=False).update({"used": True})
    row = EmailCode(email_hash=eh, purpose=purpose, code_hash=hash_code(eh, code),
                    pending=json.dumps(pending) if pending else None, user_id=user.id if user else None,
                    expires_at=datetime.utcnow() + timedelta(seconds=AUTH_TTL))
    db.session.add(row); db.session.commit()
    session["pending_id"] = row.id
    return redirect(url_for("verify"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        name, email, uname = f.get("name", "").strip(), f.get("email", "").strip().lower(), f.get("username", "").strip()
        pw, pw2 = f.get("password", ""), f.get("password2", "")
        if not (1 <= len(name) <= 20):
            flash("사용자 이름은 1~20자로 입력해 주세요.")
        elif not EMAIL_RE.match(email) or len(email) > 254:
            flash("올바른 이메일 주소를 입력해 주세요.")
        elif not USER_RE.match(uname):
            flash("아이디는 3~30자, 영문/숫자/_ 만 가능합니다.")
        elif len(pw) < 8:
            flash("비밀번호는 8자 이상이어야 합니다.")
        elif pw != pw2:
            flash("비밀번호 확인이 일치하지 않습니다.")
        elif User.query.filter_by(email_hash=lookup(email)).first():
            flash("이미 가입된 이메일입니다.")
        elif User.query.filter_by(username_hash=lookup(uname)).first():
            flash("이미 사용 중인 아이디입니다.")
        else:
            pending = dict(name_enc=enc(name), email_enc=enc(email), username_enc=enc(uname),
                           username_hash=lookup(uname), password_hash=generate_password_hash(pw))
            r = issue_code(email, "register", pending=pending)
            if r: return r
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        uname = request.form.get("username", "").strip()
        key = (request.remote_addr, uname.lower())
        now = time.time()
        tries = [t for t in _login_fails.get(key, []) if now - t < 60]
        if len(tries) >= 5:
            flash("시도가 너무 많습니다. 1분 뒤에 다시 해주세요.")
            return render_template("login.html")
        u = User.query.filter_by(username_hash=lookup(uname)).first()
        if u and check_password_hash(u.password_hash, request.form.get("password", "")):
            session.clear()
            session["uid"], session["uname"] = u.id, dec(u.name_enc)
            return redirect(url_for("index"))
        tries.append(now); _login_fails[key] = tries
        flash("아이디 또는 비밀번호가 틀렸습니다.")
    return render_template("login.html")

def recover(purpose, title):
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not EMAIL_RE.match(email):
            flash("올바른 이메일 주소를 입력해 주세요.")
        else:
            u = User.query.filter_by(email_hash=lookup(email)).first()
            r = issue_code(email, purpose, user=u)
            if r: return r
    return render_template("recover.html", title=title)

@app.route("/find-id", methods=["GET", "POST"])
def find_id():
    return recover("findid", "아이디 찾기")

@app.route("/reset-password", methods=["GET", "POST"])
def reset_request():
    return recover("reset", "비밀번호 재설정")

@app.route("/verify", methods=["GET", "POST"])
def verify():
    row = EmailCode.query.get(session.get("pending_id") or 0)
    if not row or row.used:
        return redirect(url_for("login"))
    if request.method == "POST":
        code = re.sub(r"\D", "", request.form.get("code", ""))
        if row.expires_at < datetime.utcnow() or row.attempts >= 5:
            row.used = True; db.session.commit()
            flash("코드가 만료되었거나 시도 횟수를 넘었습니다. 다시 요청해 주세요.")
            return redirect(url_for("login"))
        row.attempts += 1
        if not hmac.compare_digest(row.code_hash, hash_code(row.email_hash, code)):
            db.session.commit()
            flash("인증코드가 올바르지 않습니다.")
            return render_template("verify.html", purpose=row.purpose)
        row.used = True
        if row.purpose == "register":
            p = json.loads(row.pending)
            if User.query.filter((User.email_hash == row.email_hash) | (User.username_hash == p["username_hash"])).first():
                db.session.commit(); flash("이미 가입된 이메일 또는 아이디입니다."); return redirect(url_for("login"))
            db.session.add(User(email_hash=row.email_hash, email_enc=p["email_enc"], username_hash=p["username_hash"],
                                username_enc=p["username_enc"], name_enc=p["name_enc"], password_hash=p["password_hash"]))
            db.session.commit(); session.pop("pending_id", None)
            flash("회원가입이 완료되었습니다. 로그인해 주세요.")
            return redirect(url_for("login"))
        u = User.query.get(row.user_id) if row.user_id else None
        db.session.commit(); session.pop("pending_id", None)
        if not u:
            flash("인증이 완료되었습니다. 가입된 이메일이라면 안내가 표시됩니다."); return redirect(url_for("login"))
        if row.purpose == "findid":
            return render_template("found.html", username=dec(u.username_enc))
        session["reset_uid"], session["reset_until"] = u.id, time.time() + 600
        return redirect(url_for("reset_new"))
    return render_template("verify.html", purpose=row.purpose)

@app.route("/reset-password/new", methods=["GET", "POST"])
def reset_new():
    if not session.get("reset_uid") or session.get("reset_until", 0) < time.time():
        return redirect(url_for("reset_request"))
    if request.method == "POST":
        pw, pw2 = request.form.get("password", ""), request.form.get("password2", "")
        if len(pw) < 8:
            flash("비밀번호는 8자 이상이어야 합니다.")
        elif pw != pw2:
            flash("비밀번호 확인이 일치하지 않습니다.")
        else:
            User.query.filter_by(id=session["reset_uid"]).update({"password_hash": generate_password_hash(pw)})
            db.session.commit()
            session.pop("reset_uid"); session.pop("reset_until")
            flash("비밀번호가 변경되었습니다. 로그인해 주세요.")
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
