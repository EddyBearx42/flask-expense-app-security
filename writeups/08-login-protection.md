# Login Protection

## 漏洞描述：
### Brute Force Attack
login 無次數限制 → 可暴力破解

漏洞程式碼：
```python
# 修補前：login 對失敗次數完全沒有限制
user = conn.execute(
    "SELECT * FROM users WHERE username = ?", (username,)
).fetchone()
conn.close()

if user and check_password_hash(user[2], password):
    session["user_id"] = user[0]
    session["username"] = user[1]
    return redirect(url_for("index"))
else:
    return render_template("login.html", error="帳號密碼錯誤")
```

## 攻擊流程：
用 Burp Intruder 做字典攻擊（Sniper 模式）
(這邊用常見的 50 組密碼當攻擊字典)

![intruder](images/08-login-protection/intruder.png)

過濾 status code 可以看到一筆 302(redirect)，登入成功

![brute-force_success](images/08-login-protection/brute-force_success.png)

### 補充
#### per-session csrf_token vs per-request csrf_token
- per-session: 整個 session 固定，一個 session cookie 的 token 不會變，固定那顆就能一路打到底 ✅
- per-request：每次請求都換，固定 token 第二發就失效，得用 Burp 的「抓取每次回應的新 token」進階設定（Community 版還做不到，要 Pro）

本次專案使用的是 per-session

#### per-request csrf_token vs rate limiting / lockout

- per-request CSRF token：每次請求換一顆新 token。它防的是 CSRF，跟暴力破解無關。而且對暴力破解幾乎沒用——攻擊者如果能先 GET 登入頁拿到當次 token、再帶著打，一樣能繼續猜，只是多一步。

- rate limiting / lockout：這才是針對暴力破解的防護，核心是「算次數、超過就擋」，跟 token 怎麼發完全無關。


## 修補：
採用 rate limiting（限時封鎖）而非永久 lockout，避免被拿來 DoS victim（攻擊者故意一直打錯 victim 的密碼 → 把 victim 鎖死）

檢查單位使用 IP + 帳號雙維度（擋 spraying + botnet）

### 先寫好防護機制：
「過去 15 分鐘內的失敗次數」= 把清單裡時間戳 > (現在 - 900 秒) 的留下來，數它的長度。900 秒 = 15 分鐘。太舊的就是雜訊，濾掉。
```python
import time

FAIL_WINDOW = 900      # 15 分鐘
FAIL_LIMIT = 5         # 錯誤上限 
login_fails = {}       # key -> [失敗時間戳, ...]


# 紀錄登入失敗次數
def record_fail(key):
    login_fails.setdefault(key, []).append(time.time())

# 重置失敗紀錄
def clear_fail(key):
    login_fails.pop(key, None)

# 檢查&更新登入失敗次數/時效
def too_many_fails(key):
    now = time.time()
    # 只留下視窗內的時間戳，順便更新回去
    recent = [t for t in login_fails.get(key, []) if t > now - FAIL_WINDOW]
    login_fails[key] = recent
    return len(recent) >= FAIL_LIMIT
```
### 加入 login 路由
```diff
# 加入來源IP作為檢查單位
+ip = request.remote_addr   
# 先檢查帳號有無被鎖 (放在查詢前以省資源)
+if too_many_fails(username) or too_many_fails(ip):
+   abort(429)

user = conn.execute(
    "SELECT * FROM users WHERE username = ?", (username,)
).fetchone()
conn.close()

if user and check_password_hash(user[2], password):
    session["user_id"] = user[0]
    session["username"] = user[1]

    # 登入成功, 重置失敗紀錄
+   clear_fail(username)
+   clear_fail(ip)
    return redirect(url_for("index"))
else:
# 登入失敗, record login failed
+   record_fail(username)
+   record_fail(ip)
    return render_template("login.html", error="帳號密碼錯誤")
```
更嚴格的版本：
被鎖期間每次嘗試還是 record_fail。這樣視窗裡的時間戳會一直被最新的嘗試往後推，只要攻擊者不停手，15 分鐘的倒數就一直重置 → 他會被無限期鎖住，直到他「安靜 15 分鐘」才解鎖 

代價：同一個 NAT 下的正常使用者如果也在這 IP 上登入，會被連坐得更久

這邊選了比較寬鬆的、15 分鐘後自動解，因為對正常使用者友善，嚴格版有被 DoS 攻擊的可能

## 驗證：
before/after Intruder、Flask log、鎖期間正確密碼也擋
### 用 Burp Intruder 重新攻擊一次做驗證

![brute-forced_failed](images/08-login-protection/brute-forced_failed.png)

### Flask log
![flask_log](images/08-login-protection/flask_log.png)

前 5 次嘗試後，第 6 次起全部被擋(429)

### 在鎖定期間用 Burp Repeater 發送一筆正確帳密

![brute-force_double_checl](images/08-login-protection/brute-force_double_checl.png)

一樣被擋，證明鎖定期間無法用正確密碼繞過，防禦成功!

## 限制與正式環境：

- 記憶體 dict 重啟歸零，而且多個 worker 不共享，prod 用 Redis（快、能設過期時間、多進程共享）
- IP 鎖連坐 NAT 使用者的取捨：
    - 以帳號為主、IP 為輔，門檻放寬：帳號鎖得嚴（5 次），IP 只在「明顯異常」時才擋(如 1 分鐘內 100 次)。 代價：對單一帳號的分散式攻擊防禦變弱
    - 用 CAPTCHA 取代硬性封鎖(業界最常見的解法): 超過門檻後不是回 429，而是要求通過 CAPTCHA。真人能繼續用，自動化腳本被擋。 代價：使用者體驗變差、要接第三方服務
    - 漸進式延遲而非封鎖：失敗越多次、回應越慢。 代價：開發伺服器 sleep 會卡 thread，要非同步才行
    - 更細的指紋：除了 IP 再看 User-Agent、裝置指紋、cookie，但這些都可偽造，只是提高成本

### rate limiting 永遠是「安全性 vs 可用性」的拉鋸。鎖太鬆擋不住攻擊，鎖太緊誤傷真人。沒有完美解，只有適合情境的平衡點

## 延伸： User Enumeration（註冊頁帳號列舉）
login 頁已經用統一錯誤訊息「帳號密碼錯誤」，本身不洩漏帳號是否存在，漏洞只在註冊頁
### 攻擊流程 
透過列舉使用者名稱觀察回應

### 手動列舉

輸入一個不存在的使用者做測試

![register_test](images/08-login-protection/register_test.png)

![register_success](images/08-login-protection/register_success.png)

註冊成功

輸入存在使用者做測試

![register_failed](images/08-login-protection/register_failed.png)

回應顯示「此帳號已有人使用」，列舉成功

### 自動化列舉

也可以用 Burp Intruder 或 ffuf 等自動化工具做列舉

這邊僅以 Burp Intruder 做示意，不列舉
![User_enum](images/08-login-protection/User_enum.png)


### 修補取捨
註冊頁天生難完全避免列舉（總得告訴使用者帳號被佔用），常見緩解是：
- 不直接說重複，改用 email 驗證流程
- 加 CAPTCHA / rate limiting
