# CSRF
## 漏洞描述：
CSRF ——「借用受害者已登入的身分，誘導他的瀏覽器送出他沒打算送的請求」

## 攻擊前提：
受害者已登入、且在同個瀏覽器開了攻擊頁

## 攻擊過程：
![entry_24](<images/07-CSRF/entry_24.png>)

選擇 entry 24(房租)做刪除

### Payload
```html
<!DOCTYPE html>
<html lang="zh-Hant">
<head>
  <meta charset="utf-8">
  <title>可愛貓咪圖片大集合</title>
</head>
<body>
  <h1>🐱 歡迎來看貓咪！載入中...</h1>
  <p>（這頁看起來人畜無害，但背景正在用目標的身分偷送請求）</p>

  <!--
    CSRF 攻擊表單：
    這個表單會在頁面載入後「自動」送出，受害者完全不會察覺

    1. action = 要攻擊的網址。寫受害者某筆帳目的刪除網址，
       例如 http://127.0.0.1:5000/entry/__id__/delete
    2. method = 送出的方法
    3. 若刪除需要帶欄位才放 input；這邊的刪除路由不需要任何欄位，
       所以 form 裡可以不放 input，直接送空 POST 即可。
  -->

  <form id="attack" action="http://127.0.0.1:5000/entry/24/delete" method="POST">
    <!--  這裡刪除不需要欄位，留空即可 -->
  </form>

  <script>
    // 頁面一載入就自動送出上面的表單，不需要受害者按任何按鈕
    document.getElementById("attack").submit();
  </script>
</body>
</html>
```


### 這邊先用不同帳號登入打開 csrf.html

![login_as_eddy](<images/07-CSRF/login_as_eddy.png>)

![IDOR_fixed](<images/07-CSRF/IDOR_fixed.png>)

⬆️ 登入的不是擁有者，CSRF 請求帶的是 eddy 的 cookie，owner 檢查不通過（404）

### 再用受害者帳號登入打開 csrf.html

![login_as_victim](<images/07-CSRF/login_as_victim.png>)

![CSRF_success](<images/07-CSRF/CSRF_success.png>)

⬆️ 成功刪除 entry 24(房租)後 redirect 回/ledger/id

可以看到上一篇已經把 IDOR 修好了(用不同帳號無法存取資源)，CSRF 還是成功 —— owner 檢查全過、帳目照樣被刪

## 為什麼權限檢查擋不住：
請求帶著受害者本人的 cookie，伺服器看起來就是本人操作

## 修補：CSRF Token

### Step 1 secrets 產生存 session
加在 app.py 上方
```python
import secrets
from flask import abort   # 記得 import

def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]

@app.context_processor
def inject_csrf():
    return {"csrf_token": get_csrf_token}
```

### Step 2 每個 POST 表單塞進 hidden input
需要加的表單清單(全部都是會改東西的)
- templates/ledger_detail.html
    - 刪除項目的 form
    - 上傳收據的 form
    - 新增項目（/add）的 form

- templates/new_ledger.html → 新增帳本的 form
- templates/login.html → 登入 form
- templates/register.html → 註冊 form

#### 補充：為什麼 login / register 也要防？
實務面：用的是 before_request 全域檢查，所有 POST 都會被檢查。login/register 的表單如果不加 token，使用者一登入就會被自己擋下來回 403。所以不加就會壞

安全面：防 Login CSRF (攻擊者偽造一個「用攻擊者自己帳號登入」的請求，誘導你點開 → 你的瀏覽器在不知情下登入了「攻擊者的帳號」。接著你以為在用自己的帳號記帳，其實所有資料都存進攻擊者的帳號，他事後登入就全看到了)

所以登入端點也要防

### Step 3 每次 POST 都驗證（加在 app.py，路由的上面）
```python
@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("csrf_token")
        form_token = request.form.get("csrf_token")
        if not token or token != form_token:
            abort(403)
```

## 原理：為什麼 token 有效

### same-origin policy(同源政策)
(瀏覽器內建的安全規則：「A 網站的 script 不能讀取 B 網站的內容」。這裡「同源」= 協定＋網域＋port 三個都一樣)

- 送請求（寫）是被允許的——所以攻擊者的 csrf.html 能對你的 app 送出 POST（這就是 CSRF 存在的原因）

- 讀回應（讀）是被擋的——攻擊者的頁面不能讀你 app 的 HTML、不能讀你表單裡的 token，連 app 回傳什麼都看不到

所以攻擊者讀不到也猜不到(token 是隨機的 16 bytes 值)

## 驗證
### csrf.html 回 403

![CSRF_test](<images/07-CSRF/CSRF_test.png>)

![CSRF_failed](<images/07-CSRF/CSRF_failed.png>)

![CSRF_failed_result](<images/07-CSRF/CSRF_failed_result.png>)

刪除失敗!

### 正常操作仍可用

![normal_delete](<images/07-CSRF/normal_delete.png>)

![normal_delete_success](<images/07-CSRF/normal_delete_success.png>)

刪除成功!

## 補充：SameSite cookie（多一層防護）
之後在 app.py 加上 `SESSION_COOKIE_SAMESITE`，讓瀏覽器在跨站 POST 時不帶 session cookie。但它是 defense in depth，**不能取代 CSRF token**：
- 擋不住 same-site 來源（例如兄弟子網域上的 XSS、subdomain takeover）
- `Lax` 模式下，點連結的 GET 仍會帶 cookie，所以「GET 不能改資料」的原則還是要守
