from flask import Flask, request, render_template, session, redirect, url_for, flash, abort

import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
import os
from werkzeug.utils import secure_filename
import secrets 
import time
import sys

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif"}

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or sys.exit("SECRET_KEY 未設定")
app.config.update(
    SESSION_COOKIE_SAMESITE="strict",
    SESSION_COOKIE_HTTPONLY=True,
)

# CSRF 防護
def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]

@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("csrf_token")
        form_token = request.form.get("csrf_token", "")
        if not token or not secrets.compare_digest(token, form_token):
            abort(403)

@app.context_processor
def inject_csrf():
    return {"csrf_token": get_csrf_token}

# 首頁
@app.route("/")
def index():
    return render_template("index.html", username=session.get("username"))


@app.route("/hello")
def hello():
    name = request.args.get("name", "陌生人")
    return render_template("hello.html", name=name)

FAIL_WINDOW = 900 # 15 分鐘
FAIL_LIMIT = 5
login_fails = {}  # key -> [failed stamp, ...]



# 登入 
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        # 加入來源IP作為檢查單位
        ip = request.remote_addr   
        # 先檢查帳號有無被鎖 (放在查詢前以省資源)
        if too_many_fails(username) or too_many_fails(ip):
            abort(429)

        conn = sqlite3.connect("app.db")
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        conn.close()
        
        if user and check_password_hash(user[2], password):
            session["user_id"] = user[0]
            session["username"] = user[1]

            # 登入成功, reset 計數器
            clear_fail(username)
            clear_fail(ip)
            return redirect(url_for("index"))
        else:
            # 登入失敗, record login failed
            record_fail(username)
            record_fail(ip)
            return render_template("login.html", error='帳號密碼錯誤') 
    
    return render_template("login.html")

def record_fail(key):
    login_fails.setdefault(key, []).append(time.time())

def clear_fail(key):
    login_fails.pop(key, None)

def too_many_fails(key):
    now = time.time()
    # 只留下視窗內的時間戳，順便更新回去
    recent = [t for t in login_fails.get(key, []) if t > now - FAIL_WINDOW]
    login_fails[key] = recent
    return len(recent) >= FAIL_LIMIT

# 註冊
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        pw_hash = generate_password_hash(password)

        conn = sqlite3.connect("app.db")
        try: 
            conn.execute(
                "INSERT INTO users (username, password) VALUES (?,?)",
                (username, pw_hash)
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            return render_template("register.html", error='此帳號已有人使用')
        conn.close()
        return "<h1>註冊成功!請去登入</h1>"
    
    return render_template("register.html")

# 登出 
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

# 查看帳本
@app.route("/ledgers")
def ledgers():
    if not session.get("user_id"):
        return redirect(url_for("login"))
    
    conn = sqlite3.connect("app.db")
    rows = conn.execute(
        "SELECT * FROM ledgers WHERE owner_id = ?",
        (session["user_id"],)
    ).fetchall()
    conn.close()
    return render_template("ledgers.html", ledgers=rows)

# 新增帳本
@app.route("/ledgers/new", methods=["GET", "POST"])
def new_ledger():
    if not session.get("user_id"):
        return redirect(url_for("login"))
    
    if request.method == "POST":
        name = request.form["name"]
        conn = sqlite3.connect("app.db")
        conn.execute(
            "INSERT INTO ledgers (name, owner_id) VALUES (?, ?)",
            (name, session["user_id"])
        )
        conn.commit()
        conn.close()
        return redirect(url_for("ledgers"))
    return render_template("new_ledger.html")

# 查看帳本
@app.route("/ledger/<int:ledger_id>")
def ledger_detail(ledger_id):
    if not session.get("user_id"):
        return redirect(url_for("login"))
    
    conn = sqlite3.connect("app.db")
    ledger = conn.execute(
        "SELECT * FROM ledgers WHERE id = ? AND owner_id = ?",
        (ledger_id, session["user_id"])
        ).fetchone()
    entries = conn.execute(
        "SELECT * FROM entries WHERE ledger_id = ?",(ledger_id,)
    ).fetchall()
    conn.close()
    if ledger is None:
        return "帳本不存在", 404
    return render_template("ledger_detail.html", ledger=ledger, entries=entries)

# 新增帳本項目
@app.route("/ledger/<int:ledger_id>/add", methods=["POST"])
def add_entry(ledger_id):
    if not session.get("user_id"):
        return redirect(url_for("login"))
    
    item = request.form["item"]
    amount = request.form["amount"]
    
    conn = sqlite3.connect("app.db")
    ledger = conn.execute(
        "SELECT * FROM ledgers WHERE id = ? AND owner_id = ?",
        (ledger_id, session["user_id"])
    ).fetchone()

    if ledger is None :
        conn.close()
        return "帳本不存在", 404
    
    conn.execute(
        "INSERT INTO entries(ledger_id, item, amount) VALUES (?, ?, ?)",
        (ledger_id, item, amount)
    )
    conn.commit()
    conn.close()
    return redirect(url_for("ledger_detail", ledger_id=ledger_id))

UPLOAD_FOLDER = "static/uploads"

# 上傳收據 
@app.route("/entry/<int:entry_id>/receipt", methods=["POST"])
def upload_receipt(entry_id):
    if not session.get("user_id"):
        return redirect(url_for("login"))
    
    conn = sqlite3.connect("app.db")
    entry = conn.execute(
        """SELECT entries.id, entries.ledger_id FROM entries
        JOIN ledgers ON entries.ledger_id = ledgers.id
        WHERE entries.id = ? AND ledgers.owner_id = ?""",
        (entry_id, session["user_id"])
    ).fetchone()

    if entry is None:
        conn.close()
        return "記帳項目不存在", 404
    
    f = request.files["receipt"]

    if not f or f.filename == "":
        flash("沒有上傳檔案")
        return redirect(url_for("ledger_detail", ledger_id=entry[1]))
    
    
    # 防線1：消毒檔名，去掉 ../ 和怪字元
    filename = secure_filename(f.filename)
    
    # 防線2：檢查副檔名在白名單內
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ALLOWED_EXTENSIONS:
        flash("只允許上傳圖片(png/jpg/jpeg/gif)")
        return redirect(url_for("ledger_detail", ledger_id=entry[1]))

    
     # 防線3：驗證檔案真實內容（魔數），擋「假裝成圖片的檔案」
    header = f.stream.read(8)
    f.stream.seek(0)
    is_image = (
        header.startswith(b"\x89PNG\r\n\x1a\n")
        or header.startswith(b"\xff\xd8\xff")
        or header.startswith(b"GIF87a")
        or header.startswith(b"GIF89a")
    )
    if not is_image:
        flash("只允許上傳圖片(png/jpg/jpeg/gif)")
        return redirect(url_for("ledger_detail", ledger_id=entry[1]))

    save_path = os.path.join(UPLOAD_FOLDER, filename)
    f.save(save_path)

    conn.execute(
        "UPDATE entries SET receipt = ? WHERE id = ?",
        (filename, entry_id)
    )
    conn.commit()
    conn.close()
    return redirect(url_for("ledger_detail", ledger_id=entry[1]))


@app.route("/entry/<int:entry_id>/delete", methods=["POST"])
def delete_entry(entry_id):
    if not session.get("user_id"):
        return  redirect(url_for("login"))
    
    conn = sqlite3.connect("app.db")

    # 檢查擁有者
    entry = conn.execute(
        """SELECT ledger_id FROM entries
        JOIN ledgers ON entries.ledger_id = ledgers.id 
        WHERE entries.id = ? AND ledgers.owner_id = ?""",
        (entry_id, session["user_id"])
    ).fetchone()


    if entry is None:
        conn.close()
        return "查無項目", 404

    conn.execute(
        "DELETE FROM entries WHERE id = ?",(entry_id,)
    )

    
    conn.commit()
    conn.close()

    return redirect(url_for("ledger_detail", ledger_id=entry[0])) 


