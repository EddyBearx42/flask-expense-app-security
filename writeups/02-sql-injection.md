# SQL Injection:登入繞過
## 漏洞描述：
login 的 SQL 用 f-string 拼接使用者輸入

漏洞程式碼：
```python
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("app.db")
        # 設計不安全：直接把輸入拼進 SQL
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        user = conn.execute(query).fetchone()
        conn.close()

        if user:
            return f"<h1>登入成功！歡迎 {user[1]}</h1>"
        else:
            return render_template("login.html", error="帳號或密碼錯誤")

    return render_template("login.html")
```   
## 成因：
資料和程式碼混在一起，這與 01-reflected-xss 是同一類問題（Injection），差別只在這次目標是資料庫

## 攻擊過程：
payload1: 
在帳號輸入：alice';-- -，密碼隨便輸入

app 背後執行的 SQL
```SQL
SELECT * FROM users WHERE username = 'alice';-- -' AND password = 'xxx'
```

![payload1_success](<images/02-sql-injection/payload1_success.png>)


payload2:
在帳號輸入：' OR 1=1;-- -，密碼隨便輸入

app 背後執行的 SQL
```SQL
SELECT * FROM users WHERE username = '' OR 1=1;-- -' AND password = 'xxx'
```

![payload2_success](<images/02-sql-injection/payload2_success.png>)


## 影響：
不需密碼即可登入任意帳號、可指定登入 admin、延伸可能撈出整個資料庫


## 修補方式：
參數化查詢 (Parameterized Query)：SQL 結構先固定，使用者輸入只會被當成「資料」代入 `?`，不會再被解析成 SQL 語法

> 此時密碼仍是明碼比對，密碼儲存的問題在 [03-password-storage_secure-session.md](03-password-storage_secure-session.md) 修補


before/after

```diff
def login():
    ...
    conn = sqlite3.connect("app.db")
-   query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
-   user = conn.execute(query).fetchone()
+   user = conn.execute(
+   "SELECT * FROM users WHERE username = ? AND password = ?",
+   (username, password)
+   ).fetchone()
    conn.close()
```
## 驗證：
同樣的 payload 現在失敗

![payload1 登入失敗](<images/02-sql-injection/payload1_failed.png>)

![payload2 登入失敗](<images/02-sql-injection/payload2_failed.png>)

正常登入

![正常登入](<images/02-sql-injection/login.png>)

![登入成功](<images/02-sql-injection/login_success.png>)

登入成功
