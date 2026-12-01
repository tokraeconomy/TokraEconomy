# -*- coding: utf-8 -*-
"""
خادم منظومة شؤون الطلبة والقاعات - كلية الاقتصاد فرع توكرة
تصميم وبرمجة: أ. خالد اسباقة  |  0925364026

التشغيل:   pip install flask   ثم   python server.py
ثم افتح  http://localhost:5000  (ومن الهواتف والأجهزة الأخرى على نفس الشبكة افتح العنوان الظاهر في النافذة)
البيانات تُحفظ في ملف qaat.db بجانب هذا الملف، ونسخ احتياطية تلقائية في مجلد backups
"""
import os, sys, json, sqlite3, time, socket, threading, webbrowser, secrets
from datetime import datetime
from flask import Flask, request, jsonify, session, send_file, Response
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(os.path.abspath(__file__))
RES = getattr(sys, "_MEIPASS", BASE)
DB = os.path.join(BASE, "qaat.db")
BK = os.path.join(BASE, "backups")
PORT = int(os.environ.get("QAAT_PORT", "5000"))
os.makedirs(BK, exist_ok=True)

# القسم -> الصلاحيات التي تسمح بتعديله (المدير يملك الكل)، و cfg للمدير فقط
SECTIONS = {"students": ["students"], "lectures": ["sched"], "groups": ["newst", "sched"],
            "newst": ["newst"], "grads": ["grads"], "cfg": []}


def run(sql, args=()):
    c = sqlite3.connect(DB, timeout=15)
    c.row_factory = sqlite3.Row
    try:
        cur = c.execute(sql, args)
        rows = cur.fetchall()
        c.commit()
        return rows
    finally:
        c.close()


def init():
    c = sqlite3.connect(DB)
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(u TEXT PRIMARY KEY, name TEXT, h TEXT, role TEXT, perms TEXT);
    CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS forms(sid TEXT PRIMARY KEY, ctype TEXT, data BLOB);
    CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY AUTOINCREMENT, t TEXT, u TEXT, n TEXT, a TEXT, d TEXT);
    CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
    """)
    if not c.execute("SELECT 1 FROM meta WHERE k='secret'").fetchone():
        c.execute("INSERT INTO meta VALUES('secret',?)", (secrets.token_hex(32),))
    c.commit()
    key = c.execute("SELECT v FROM meta WHERE k='secret'").fetchone()[0]
    c.close()
    return key


app = Flask(__name__)
app.secret_key = init()
app.config.update(MAX_CONTENT_LENGTH=64 * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
FAILS = {}


def cur():
    u = session.get("u")
    if not u:
        return None
    r = run("SELECT * FROM users WHERE u=?", (u,))
    return dict(r[0]) if r else None


def can(me, perms):
    return me["role"] == "manager" or any(p in json.loads(me["perms"] or "[]") for p in perms)


def err(msg, code):
    return jsonify(error=msg), code


def add_log(u, n, a, d=""):
    run("INSERT INTO log(t,u,n,a,d) VALUES(?,?,?,?,?)",
        (datetime.now().isoformat(timespec="seconds"), u, n, a, d))


def pub(r):
    return {"u": r["u"], "name": r["name"], "role": r["role"], "perms": json.loads(r["perms"] or "[]")}


@app.route("/")
def index():
    p = os.path.join(BASE, "qaat.html")
    return send_file(p if os.path.exists(p) else os.path.join(RES, "qaat.html"))


@app.route("/api/ping")
def ping():
    return jsonify(ok=True, setup=not run("SELECT 1 FROM users LIMIT 1"))


@app.route("/api/setup", methods=["POST"])
def setup():
    if run("SELECT 1 FROM users LIMIT 1"):
        return err("تم إنشاء المدير مسبقاً", 403)
    j = request.get_json(force=True)
    u, p = (j.get("u") or "").strip(), j.get("p") or ""
    if not u or len(p) < 4:
        return err("بيانات غير كافية", 400)
    run("INSERT INTO users VALUES(?,?,?,?,?)", (u, j.get("name") or u, generate_password_hash(p), "manager", "[]"))
    add_log(u, j.get("name") or u, "إنشاء حساب المدير")
    return jsonify(ok=True)


@app.route("/api/login", methods=["POST"])
def login():
    ip = request.remote_addr
    cnt, until = FAILS.get(ip, (0, 0))
    if until > time.time():
        return err("محاولات كثيرة، انتظر دقيقة ثم أعد المحاولة", 429)
    j = request.get_json(force=True)
    u, p = (j.get("u") or "").strip(), j.get("p") or ""
    r = run("SELECT * FROM users WHERE u=?", (u,))
    if not r or not check_password_hash(r[0]["h"], p):
        cnt += 1
        FAILS[ip] = (cnt, time.time() + 60 if cnt >= 5 else 0)
        add_log(u, u, "محاولة دخول فاشلة", ip)
        return err("اسم المستخدم أو كلمة المرور غير صحيحة", 401)
    FAILS.pop(ip, None)
    session["u"] = u
    add_log(u, r[0]["name"], "تسجيل دخول", ip)
    return jsonify(ok=True)


@app.route("/api/logout", methods=["POST"])
def logout():
    me = cur()
    if me:
        add_log(me["u"], me["name"], "تسجيل خروج")
    session.clear()
    return jsonify(ok=True)


@app.route("/api/me")
def me_():
    me = cur()
    return jsonify(pub(me)) if me else err("غير مسجل", 401)


@app.route("/api/chpw", methods=["POST"])
def chpw():
    me = cur()
    if not me:
        return err("غير مسجل", 401)
    j = request.get_json(force=True)
    if not check_password_hash(me["h"], j.get("old") or ""):
        return err("كلمة المرور الحالية خاطئة", 403)
    if len(j.get("new") or "") < 4:
        return err("كلمة المرور قصيرة", 400)
    run("UPDATE users SET h=? WHERE u=?", (generate_password_hash(j["new"]), me["u"]))
    add_log(me["u"], me["name"], "تغيير كلمة المرور")
    return jsonify(ok=True)


def manager():
    me = cur()
    return me if me and me["role"] == "manager" else None


@app.route("/api/users", methods=["GET", "POST"])
def users():
    me = manager()
    if not me:
        return err("للمدير فقط", 403)
    if request.method == "GET":
        return jsonify([pub(r) for r in run("SELECT * FROM users ORDER BY role, u")])
    j = request.get_json(force=True)
    u = (j.get("u") or "").strip()
    if not u or len(j.get("pw") or "") < 4:
        return err("بيانات غير كافية", 400)
    if run("SELECT 1 FROM users WHERE u=?", (u,)):
        return err("اسم المستخدم موجود", 409)
    run("INSERT INTO users VALUES(?,?,?,?,?)", (u, j.get("name") or u, generate_password_hash(j["pw"]), "staff", json.dumps(j.get("perms") or [])))
    add_log(me["u"], me["name"], "إضافة موظف", u)
    return jsonify(ok=True)


@app.route("/api/users/<u>", methods=["PUT", "DELETE"])
def user_one(u):
    me = manager()
    if not me:
        return err("للمدير فقط", 403)
    if request.method == "DELETE":
        if u == me["u"]:
            return err("لا يمكن حذف حساب المدير", 400)
        run("DELETE FROM users WHERE u=?", (u,))
        add_log(me["u"], me["name"], "حذف مستخدم", u)
    else:
        perms = request.get_json(force=True).get("perms") or []
        run("UPDATE users SET perms=? WHERE u=? AND role!='manager'", (json.dumps(perms), u))
        add_log(me["u"], me["name"], "تعديل صلاحيات", u + ": " + "، ".join(perms))
    return jsonify(ok=True)


@app.route("/api/users/<u>/pw", methods=["POST"])
def user_pw(u):
    me = manager()
    if not me:
        return err("للمدير فقط", 403)
    pw = request.get_json(force=True).get("pw") or ""
    if len(pw) < 4:
        return err("كلمة المرور قصيرة", 400)
    run("UPDATE users SET h=? WHERE u=?", (generate_password_hash(pw), u))
    add_log(me["u"], me["name"], "تغيير كلمة مرور مستخدم", u)
    return jsonify(ok=True)


@app.route("/api/data")
def data_all():
    if not cur():
        return err("غير مسجل", 401)
    return jsonify({r["k"]: json.loads(r["v"]) for r in run("SELECT * FROM kv")})


@app.route("/api/data/<k>", methods=["PUT"])
def data_put(k):
    me = cur()
    if not me:
        return err("غير مسجل", 401)
    if k not in SECTIONS:
        return err("قسم غير معروف", 400)
    if not can(me, SECTIONS[k]):
        return err("لا تملك صلاحية تعديل هذا القسم", 403)
    run("INSERT OR REPLACE INTO kv VALUES(?,?)", (k, json.dumps(request.get_json(force=True)["value"], ensure_ascii=False)))
    return jsonify(ok=True)


@app.route("/api/form/<sid>", methods=["GET", "PUT"])
def form(sid):
    me = cur()
    if not me:
        return err("غير مسجل", 401)
    if request.method == "GET":
        r = run("SELECT * FROM forms WHERE sid=?", (sid,))
        return Response(r[0]["data"], mimetype=r[0]["ctype"]) if r else err("لا توجد استمارة", 404)
    if not can(me, ["students"]):
        return err("لا تملك صلاحية رفع الاستمارات", 403)
    run("INSERT OR REPLACE INTO forms VALUES(?,?,?)", (sid, request.content_type or "application/pdf", request.get_data()))
    return jsonify(ok=True)


@app.route("/api/log", methods=["GET", "POST"])
def log_():
    me = cur()
    if not me:
        return err("غير مسجل", 401)
    if request.method == "POST":
        j = request.get_json(force=True)
        add_log(me["u"], me["name"], str(j.get("a", ""))[:200], str(j.get("d", ""))[:500])
        return jsonify(ok=True)
    if me["role"] != "manager":
        return err("السجل للمدير فقط", 403)
    return jsonify([dict(r) for r in run("SELECT t,u,n,a,d FROM log ORDER BY id DESC LIMIT 5000")])


def backup_loop():
    while True:
        try:
            dst = os.path.join(BK, "qaat-" + datetime.now().strftime("%Y%m%d-%H%M") + ".db")
            s, d = sqlite3.connect(DB), sqlite3.connect(dst)
            s.backup(d); d.close(); s.close()
            files = sorted(f for f in os.listdir(BK) if f.endswith(".db"))
            for f in files[:-30]:
                os.remove(os.path.join(BK, f))
        except Exception as e:
            print("backup error:", e)
        time.sleep(6 * 3600)


def local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]; s.close(); return ip
    except Exception:
        return "127.0.0.1"


if __name__ == "__main__":
    threading.Thread(target=backup_loop, daemon=True).start()
    print(f"\nعلى هذا الجهاز: http://localhost:{PORT}\nعلى الأجهزة الأخرى (نفس الشبكة): http://{local_ip()}:{PORT}\n")
    if not os.environ.get("QAAT_NOBROWSER"):
        threading.Timer(1.5, lambda: webbrowser.open(f"http://localhost:{PORT}")).start()
    app.run(host="0.0.0.0", port=PORT, threaded=True)
