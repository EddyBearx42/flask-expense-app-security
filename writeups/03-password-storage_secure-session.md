# 密碼儲存與 Session 安全

本篇分兩部分：Part 1 密碼怎麼存，Part 2 登入之後的「身分」（session）怎麼保護。

# Part 1：密碼明碼儲存
## 漏洞描述：密碼以明碼儲存

## 影響：
資料庫外洩 = 所有密碼外洩，加上密碼重用導致的撞庫攻擊（Credential Stuffing）風險 

## 修補方式：
密碼雜湊（scrypt）+ salt (salt 的作用是讓彩虹表（rainbow table）失效、並隱藏相同密碼)

> 為什麼不用 MD5 / SHA-256？它們設計得很快，攻擊者拿到資料庫後每秒可以猜上億次。scrypt 是刻意設計成「慢、吃記憶體」的演算法，讓離線暴力破解的成本大幅提高。Werkzeug 的 generate_password_hash() 預設就是 scrypt，並自動加上隨機 salt

註冊時將密碼轉換成 hash：
```python
        pw_hash = generate_password_hash(password)

        conn = sqlite3.connect("app.db")
        try: 
            conn.execute(
                "INSERT INTO users (username, password) VALUES (?,?)",
                (username, pw_hash)
            )
            conn.commit()
```

登入時使用 hash 做驗證
```python
user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,) 
            ).fetchone()
        conn.close()

if user and check_password_hash(user[2], password):
            return f"<h1>登入成功! 歡迎 {user[1]}</h1>"
        else:
            return render_template("login.html", error='帳號密碼錯誤') 
```
## 延伸：
明碼(alice, bob) vs 雜湊(eddy)
![明碼(alice, bob) vs Hash(eddy)](<images/03-password-storage/password_stored.png>)

# Part 2：Session 安全

## 背景：Flask 的 session 存在哪裡？
Flask 預設的 session 是 **client-side session**：登入後伺服器把 `user_id`、`username`、`csrf_token` 等資料放進 cookie，交給瀏覽器保管。cookie 的格式是：

```
<base64 編碼的 JSON>.<timestamp>.<簽章>
```

- **有簽章、沒加密**：任何人拿到 cookie 都能 base64 解碼看到內容（見 [00 的 03 retest](00-Burp-retest.md#03-session)），所以 session 裡不能放機密資料
- **簽章用 `secret_key` 計算**：伺服器收到 cookie 時會重新算一次簽章比對，內容被改過就對不上，整個 session 會被丟棄

## 漏洞描述：secret_key 寫死在程式碼裡
開發初期 `secret_key` 直接寫死在 app.py。程式碼一旦上傳到 GitHub，key 就等於公開。

## 影響
簽章能防竄改，前提是攻擊者不知道 `secret_key`。拿到 key 的攻擊者不需要「偽造簽章」，而是可以**合法地**幫任何內容簽章：

1. 把 session 改成 `{"user_id": <受害者的 id>}`
2. 用外洩的 key 簽好
3. 帶著這個 cookie 送請求 → 伺服器完全相信 → **帳號接管**（不需要密碼）

## 修補
### 1. secret_key 改從環境變數讀取，並 fail fast
```diff
-app.secret_key = "<寫死的字串>"
+app.secret_key = os.environ.get("SECRET_KEY") or sys.exit("SECRET_KEY 未設定")
```

產生夠隨機的 key，並在啟動前設定：
```bash
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
```

為什麼沒設定時要直接停下來（fail fast），而不是用預設值繼續跑？
- `os.environ.get("SECRET_KEY", "dev-key")` 這種寫法，忘記設定時會**安靜地**改用預設值，而預設值就寫在公開的程式碼裡，結果跟寫死 key 一樣
- 直接報錯，部署時第一時間就會發現

> 用 `export` 設定的環境變數只存在該 Terminal 的記憶體中，不會寫進任何檔案；若改用 `.env` 檔保存，`.env` 必須列入 `.gitignore`

### 2. key 外洩時：輪換（rotation）
只把 key 從 GitHub 刪掉不夠，舊 key 還留在 git 歷史裡，也可能早已被爬走。已公開的 secret 一律視為外洩，唯一解法是**換新的 key**。

換 key 的效果：所有用舊 key 簽的 cookie 驗證失敗 → session 被當成空的 → **所有人被強制登出**，攻擊者手上偽造的 cookie 也一起失效。

實測：換 key 後重新整理已登入的頁面，session 裡的 `user_id` 和 `csrf_token` 都消失了，送出表單時被 CSRF 檢查擋下（403），直接開頁面則被導回登入頁。

### 3. Cookie 屬性
```python
app.config.update(
    SESSION_COOKIE_SAMESITE="strict",
    SESSION_COOKIE_HTTPONLY=True,
)
```

| 屬性 | 作用 | 擋什麼 |
|---|---|---|
| HttpOnly | JavaScript 不能用 `document.cookie` 讀取 | XSS 偷 cookie（但擋不住 XSS 本身，見 [05](05-file-upload.md)） |
| SameSite | 跨站請求不帶 cookie | CSRF 的多一層防護（不能取代 token，見 [07](07-CSRF.md)） |
| Secure | 只在 HTTPS 傳送 cookie | 網路監聽偷 cookie |

> `Secure` 目前沒開：本機用的是 HTTP，開了之後瀏覽器不會送出 cookie，會導致無法登入。留到部署（HTTPS）時再開
>
> 小陷阱：設定值要用布林值 `True`，不能寫字串 `"true"`。Python 裡任何非空字串都是 truthy，`bool("false")` 也是 `True`

## 驗證
用 Burp Decoder 解碼 session、竄改 `user_id` 後重新編碼送出 → 簽章驗證失敗 → 302 導回 /login，無法冒充他人；原本的 cookie 則正常回 200。詳見 [00 的 03 retest](00-Burp-retest.md#03-session)。
