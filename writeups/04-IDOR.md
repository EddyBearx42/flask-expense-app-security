# IDOR
## 漏洞描述：
`/ledger/<id>` 和 `/ledger/<id>/add` 只檢查「有沒有登入」，沒檢查「這本帳本是不是你的」

漏洞程式碼：
```python
@app.route("/ledger/<int:ledger_id>")
def ledger_detail(ledger_id):
    if not session.get("user_id"):
        return redirect(url_for("login"))
    
    conn = sqlite3.connect("app.db")
    # ⚠️ 故意漏洞：只用 ledger_id ，沒檢查這本帳本是不是我的
    ledger = conn.execute(
        "SELECT * FROM ledgers WHERE id = ?",(ledger_id,)
        ).fetchone()
    entries = conn.execute(
        "SELECT * FROM entries WHERE ledger_id = ?",(ledger_id,)
    ).fetchall()
    conn.close()
    if ledger is None:
        return "帳本不存在", 404
    return render_template("ledger_detail.html", ledger=ledger, entries=entries)
```

```python
def add_entry(ledger_id):
    if not session.get("user_id"):
        return redirect(url_for("login"))
    
    item = request.form["item"]
    amount = request.form["amount"]
    
    conn = sqlite3.connect("app.db")
    # ⚠️ 故意漏洞：只用 ledger_id ，沒檢查這本帳本是不是我的
    conn.execute(
        "INSERT INTO entries(ledger_id, item, amount) VALUES (?, ?, ?)",
        (ledger_id, item, amount)
    )
    conn.commit()
    conn.close()
    return redirect(url_for("ledger_detail", ledger_id=ledger_id))
```    

## 成因：
Authentication（身分驗證）：你是誰？（你有登入 ✅）

Authorization（授權）：你能不能做這件事？(這本帳本是你的嗎？❌ 沒檢查)

IDOR = 缺少 Authorization
(本漏洞只做了前者、漏了後者)

## 攻擊過程：
讀：eddy 登入 → 網址改 /ledger/2 → 看到 victim 的薪水房租
![eddy_login](<images/04-IDOR/eddy_login.png>)

![IDOR payload](<images/04-IDOR/IDOR payload.png>)

![IDOR success](<images/04-IDOR/IDOR success.png>)

讀取成功!


寫：用 Console 的 fetch 發 POST → 成功塞一筆進 victim 帳本

![JS payload](<images/04-IDOR/JS payload.png>)

![JS payload success](<images/04-IDOR/JS payload success.png>)

寫入成功了，看到的 404 是後面那個「讀取頁」擋下來的，因為 fetch 預設會自動跟隨轉址（redirect）
整個過程是：
1. POST /ledger/2/add → 資料被寫進 victim 帳本 ✅（對攻擊者來說成功）
2. add_entry 最後 return redirect(...) 轉址到 /ledger/2
3. fetch 自動跟過去，GET /ledger/2 → 這個頁面當時已經修好了（有 owner 檢查），eddy 不是擁有者 → 回 404
4. console 看到的，是最後那個 404，不是第一步寫入的結果

判斷寫入 IDOR 有沒有成功，要看資料庫裡有沒有被塞東西，不是看狀態碼。

## 影響：
任意存取/竄改他人私密財務資料；在真實系統可能是大量個資外洩

## 修補方式：
### 查詢加上 AND owner_id = ?（scoping）

```diff
def ledger_detail(ledger_id):
    ...
    conn = sqlite3.connect("app.db")
-   ledger = conn.execute(
-       "SELECT * FROM ledgers WHERE id = ?",(ledger_id,)
-   ).fetchone()
+   ledger = conn.execute(
+       "SELECT * FROM ledgers WHERE id = ? AND owner_id = ?",
+       (ledger_id, session["user_id"])
+   ).fetchone()
    entries = conn.execute(
        "SELECT * FROM entries WHERE ledger_id = ?",(ledger_id,)
    ).fetchall()
    conn.close()

 def add_entry(ledger_id):
     ...
     conn = sqlite3.connect("app.db")
+    ledger = conn.execute(
+        "SELECT * FROM ledgers WHERE id = ? AND owner_id = ?",
+        (ledger_id, session["user_id"])
+    ).fetchone()
+    if ledger is None:
+        conn.close()
+        return "帳本不存在", 404
     conn.execute(
         "INSERT INTO entries(ledger_id, item, amount) VALUES (?, ?, ?)",
         (ledger_id, item, amount)
     )
```
一個資安小細節：回 404 還是 403？

不是你的帳本時，我們回 404（找不到），而不是 403（禁止存取）。為什麼？

403 等於告訴攻擊者：「這個帳本存在，只是你不能看」——洩漏了「id=2 存在」這個資訊。

404「找不到」則讓攻擊者分不清是「不存在」還是「存在但不給看」，洩漏更少。

## 驗證：
修補後，讀 → 404、寫 → victim 帳本不再被塞資料

讀

![eddy_login](<images/04-IDOR/eddy_login.png>)

![IDOR failed](<images/04-IDOR/IDOR failed.png>)

404，讀取失敗

寫

![JS payload](<images/04-IDOR/JS payload.png>)

![JS failed](<images/04-IDOR/JS payload failed.png>)

寫入失敗 

## 補充：
這類漏洞自動掃描難發現，因為每個請求對程式來說都合法，要理解業務邏輯才找得到
