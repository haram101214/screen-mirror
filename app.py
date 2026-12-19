import os, secrets, string, time, json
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
    password_hash = db.Column(db.String(255), nullable=False)  # 암호화(해시)된 비밀번호만 저장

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

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        if not (3 <= len(u) <= 30) or not u.replace("_", "").isalnum():
            flash("아이디는 3~30자, 영문/숫자/_ 만 가능합니다.")
        elif len(p) < 8:
            flash("비밀번호는 8자 이상이어야 합니다.")
        elif User.query.filter_by(username=u).first():
            flash("이미 사용 중인 아이디입니다.")
        else:
            db.session.add(User(username=u, password_hash=generate_password_hash(p)))
            db.session.commit()
            flash("가입 완료! 로그인해 주세요.")
            return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = User.query.filter_by(username=request.form.get("username", "").strip()).first()
        if u and check_password_hash(u.password_hash, request.form.get("password", "")):
            session.clear()
            session["uid"], session["uname"] = u.id, u.username
            return redirect(url_for("connect"))
        flash("아이디 또는 비밀번호가 틀렸습니다.")
    return render_template("login.html")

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
