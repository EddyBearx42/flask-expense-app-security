# Burp Suite 總回顧（Retest）

## 測試環境建置

### Step 1: 設定 VM 網路模式
本專案使用的 VM 軟體是 UTM，網路模式分成以下 4 種：

![vm_network_mode](images/00-Burp-retest/vm_network_mode.png)


| 模式 | Kali ↔ Mac | Kali 上網 | 家裡其他裝置 → Kali／Mac 虛擬網卡 |
|---|---|---|---|
| 橋接 | ✅ | ✅ | ✅ 連得到（跟實體機一樣站在家用網路上） |
| **共享網路** | ✅ | ✅（Mac 幫它 NAT） | ❌ |
| 只有主機端 | ✅ | ❌ | ❌ |
| 模擬 VLAN | ⚠️ Mac 連不進 VM，要設 port forwarding | ✅ | ❌ |

使用「共享網路」或「只有主機端」都可以

> 網路隔離是為了守住「漏洞版只在本機、不外曝」的原則

### Step 2: Flask 只綁定 Mac 的虛擬網卡 IP
讓 Flask 只在 Mac 給 VM 用的虛擬網卡 IP 上監聽，不綁 0.0.0.0

```bash
flask --app app run --host <IP> --debug
```

![flask_running](images/00-Burp-retest/flask_running.jpg)


驗證 Flask 沒外曝：用 lsof 確認誰在聽 port 5000。`*:5000` 是 macOS 內建的 AirPlay 接收器（ControlCenter），Flask（Python）只綁在虛擬網卡 IP 上
```bash
lsof -nP -iTCP:5000 -sTCP:LISTEN
```

![airplay](images/00-Burp-retest/airplay.jpg)


Flask 只聽 host-only IP，加上 iPad 連 wifi IP 時 Flask log 沒有該請求 → 證明 Flask 沒外曝

### Step 3: Firefox proxy + Burp listener

實作時發現 Safari 不吃系統 proxy，改用 Kali 上的 Firefox proxy

1. 下載 Firefox 的 extension - FoxyProxy，並新增 Burp proxy

![foxyproxy](images/00-Burp-retest/foxyproxy.png)

2. 確定 Burp proxy 有在監聽本地(127.0.0.1:8080)  

![burp_listener](images/00-Burp-retest/burp_listener.png)


3. 開啟 proxy 模式

![proxy_on](images/00-Burp-retest/proxy_on.png)

## Burp 工具介紹：

### Proxy / Intercept
坐在瀏覽器和伺服器中間的「中間人」，可以用來攔截監聽目標送出的 request，可以修改後送出或直接 drop
> 本篇在 07 CSRF retest 用它攔下 delete 請求、拿掉 csrf_token，驗證少了 token 會被擋。

### HTTP history
紀錄監聽目標的每筆 request / response
> 本篇在踩坑除錯時靠它的時間軸，比對出 Firefox 自動重送的那筆請求。

### Repeater
可將 proxy 攔截到的或 HTTP history 裡的 request 修改 payload 後傳送觀察 response，適合大量 trial and error
> 本篇在 02 / 04 / 06 用它重打改過的 payload(SQLi 單引號與布林、改 ledger id、改 entry id)並比對結果。

### Decoder
編碼/解碼，常用於分析、修改 cookie/token
> 本篇在 03 用它解碼 session cookie、竄改第一段的 user_id 後再送出。

### Intruder
任意指定 request 中的欄位做模糊測試(fuzzing)，可用來做 Enumeration / Brute Force Attack
> 本篇 retest 沒用到；在 08-login-protection 那篇用它對 password 欄位做字典暴破(Sniper 模式)。

## Retest 方法論
retest(修補驗證)，漏洞修補好後重新做一次測試，是正式滲透報告的一個階段，確認漏洞真的有被補起來

對照組 + 攻擊組的思維：好的測試要設計成「有漏洞 vs 沒漏洞會得到不同結果」

## 各漏洞 retest 結果摘要

> 部分測試附對照組(正常輸入)，用以證明攻擊被擋是防護生效，而非請求格式錯誤。

### 總覽
| 漏洞 | 攻擊手法 | 攻擊組結果 | 對照組 | 結論 |
|---|---|---|---|---|
| 01 Reflected XSS | 注入 script tag 到 name | 角括號被 HTML 跳脫 | 正常輸入正常顯示 | 已擋 |
| 02 SQLi | Boolean-based SQLi / 單引號 (Error-based) | 帳密錯誤、無 SQL error | 正確帳密回 302 | 已擋 |
| 03 Session | 竄改 cookie user_id | 302 轉回 login | 原 cookie 回 200 | 已擋 |
| 04 IDOR 檢視 | 改 ledger id | 404 | 自己的回 200 | 已擋 |
| 05 File Upload Vulnerability | 改副檔名/魔數/Content-Type | flash 擋下 / 不信任 CT | 真圖上傳成功 | 已擋 |
| 06 IDOR 刪除 | 改 entry id | 404 | 自己的回 302 | 已擋 |
| 07 CSRF | 拿掉或亂改 token | 403 | 帶正確 token 回 302 | 已擋 |

### 01-Reflected-XSS
注入 script 標籤到 name 參數，回應中的角括號被 Jinja 自動跳脫成 HTML entity，瀏覽器只當文字顯示、不會執行。

![01-XSS-_retest](images/00-Burp-retest/01-XSS-_retest.png)

Render 分頁確認 payload 原樣顯示為文字：

![01-retest_render](images/00-Burp-retest/01-retest_render.png)

對照組：正常輸入正常顯示

![01-legit_input](images/00-Burp-retest/01-legit_input.png)

詳見 [01-reflected-xss.md](01-reflected-xss.md)

### 02-SQL-Injection
送入單引號讓語法壞掉(error-based)，回應仍是正常的「帳號密碼錯誤」而非 SQL 錯誤，代表輸入被當成資料；boolean-based(True/False 條件)結果也無差異，證明參數化查詢有效。

![02-error_based](images/00-Burp-retest/02-error_based.png)

boolean-based：`AND 1=1`(真)與 `AND 1=0`(假)回應完全相同

![02-boolean(true)](<images/00-Burp-retest/02-boolean(true).png>)

![02-boolean(false)](<images/00-Burp-retest/02-boolenan(false).png>)

對照組：正確帳密回 302

![02-legit_login](images/00-Burp-retest/02-legit_login.png)

詳見 [02-sql-injection.md](02-sql-injection.md)

### 03-Session
用 Decoder 竄改 session cookie 第一段的 user_id 後送出，因簽章驗證失敗，Flask 丟棄整個 session，請求被導回 /login(302)，無法冒充他人。

token 解碼 (Base64)

![03-session_token](images/00-Burp-retest/03-session_token.png)

竄改 user_id 和 username 後做編碼 (Base64)

![03-encode](images/00-Burp-retest/03-encode.png)

紅色圈起來部分是 timestamp + 簽章，修改完 session 部分要加回去

![03-session_tampering](images/00-Burp-retest/03-session_tampering.png)

對照組：原本的 cookie 回 200

![03-legit_session](images/00-Burp-retest/03-legit_session.png)

詳見 [03-password-storage_secure-session.md](03-password-storage_secure-session.md)

### 04-IDOR
改請求中的 ledger id 為他人的帳本，因擁有者檢查放在查詢階段，查不到回 404。

![04-IDOR_retest](images/00-Burp-retest/04-IDOR_retest.png)

對照組：擁有者開自己的同一本帳本回 200 

![04-legit_GET](images/00-Burp-retest/04-legit_GET.png)

詳見 [04-IDOR.md](04-IDOR.md)

### 05-File-upload
攔下上傳請求，分別竄改三個地方，觀察伺服器信任的是哪一個：

| 測試 | filename | Content-Type | 檔案內容 | 結果 |
|---|---|---|---|---|
| A | cat.txt(非圖片副檔名) | image/png | 真的 JPEG | 擋下(副檔名白名單) |
| B | fake.png | image/png | 純文字(假魔數) | 擋下(魔數檢查) |
| C | cat.png | text/html | 真的 JPEG | 上傳成功 |

A、B 都被擋下，redirect 後顯示 flash「只允許上傳圖片」；C 只改 Content-Type 卻照樣成功，證明伺服器不信任客戶端給的 Content-Type，而是以副檔名＋魔數判斷。

**A：副檔名不在白名單**

![05-A](images/00-Burp-retest/05-A.png)

redirect (回應帶 flash 錯誤訊息「只允許上傳圖片」)

![05-A_redirect](images/00-Burp-retest/05-A_redirect.png)

**B：內容不是圖片(假魔數)**

![05-B](images/00-Burp-retest/05-B.png)

redirect (回應帶 flash 錯誤訊息「只允許上傳圖片」)

![05-B_redirect](images/00-Burp-retest/05-B_redirect.png)

**C：只改 Content-Type**

![05-C](images/00-Burp-retest/05-C.png)

redirect (上傳成功)

![05-C_redirect](images/00-Burp-retest/05-C_redirect.png)

對照組：正常上傳真圖，302 回帳本頁

![05-legit_upload](images/00-Burp-retest/05-legit_upload.png)

redirect (上傳成功)

![05-legit_upload_redirect](images/00-Burp-retest/05-legit_upload_redirect.png)

詳見 [05-file-upload.md](05-file-upload.md)

### 06-IDOR-delete
改 delete 請求的 entry id 為他人項目，擁有者檢查(SELECT 階段 JOIN)查不到回 404，刪除不執行。

![06-IDOR_retest](images/00-Burp-retest/06-IDOR_retest.png)

對照組：自己的回 302

![legit_delete_request](images/00-Burp-retest/legit_delete_request.png)

詳見 [06-IDOR-delete.md](06-IDOR-delete.md)

### 07-CSRF
把 csrf_token 拿掉，重現 CSRF

![07-CSRF_restest](images/00-Burp-retest/07-CSRF_restest.png)

被擋下(403)

對照組：帶正確 token 正常刪除(302)

![legit_delete_request](images/00-Burp-retest/legit_delete_request.png)

詳見 [07-CSRF.md](07-CSRF.md)


## 踩坑記錄
- Drop 後 Firefox 自動重送、關 Intercept 會放行佇列
- flash+redirect 下全部 302，要靠 flash 訊息/檔案系統/Follow redirection 分辨
- 用 Flask log + Burp history 時間軸交叉比對找真相
