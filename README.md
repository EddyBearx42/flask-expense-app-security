# Web App 攻防實作：多人共用記帳 App（OWASP Top 10）

A hands-on web security project: I built a multi-user expense-tracking web app with Flask + SQLite, deliberately introduced common vulnerabilities (XSS, SQL injection, IDOR, file upload → path traversal → SSTI, CSRF, brute force, etc.), exploited them with Burp Suite, then fixed and retested each one. Every vulnerability has a writeup (in Traditional Chinese) covering the vulnerable code, attack steps, impact, fix, and verification.

> ⚠️ **免責聲明**：本 repo 的程式碼是**已修補版本**。含漏洞的版本只在本機（隔離的虛擬網路）中執行過，從未部署到網路上。所有攻擊都只針對自己架設的環境，內容僅供學習與教學用途。

## 專案簡介
從零打造一個「多人共用記帳 app」（註冊登入、帳本、記帳項目、上傳收據），在開發過程中刻意還原真實 Web App 常見的漏洞，再以攻擊者的角度實際打一遍，最後修補並驗證。

目的是同時理解「漏洞為什麼會被寫出來」和「攻擊者怎麼利用它」，練習從開發者與滲透測試者兩種視角看同一段程式碼。

## 技術與環境
- **開發**：Python、Flask（Jinja2 樣板）、SQLite（刻意不用 ORM，以便示範 SQL Injection）
- **攻擊與測試**：Burp Suite（Proxy、Repeater、Decoder、Intruder）、Firefox + FoxyProxy、curl、瀏覽器 DevTools
- **環境**：macOS 執行 app；Kali Linux 跑在 UTM 虛擬機，以共享網路模式隔離，確保漏洞版不對外曝露

## 方法論
每個功能都跑一次完整循環：

1. **開發**：先寫出功能（刻意保留漏洞）
2. **攻擊**：以攻擊者角度找出並利用漏洞，記錄 payload 與結果
3. **修補**：找出根本原因，實作修補
4. **Retest**：用同樣的 payload 重打，並搭配**對照組**（正常輸入）證明是防護生效、而不是請求本身壞掉
5. **Writeup**：整理成報告（漏洞描述 → 成因 → 攻擊過程 → 影響 → 修補 → 驗證）

最後再用 Burp Suite 對所有漏洞做一次總回顧（[00-Burp-retest](writeups/00-Burp-retest.md)），模擬正式滲透測試報告中的修補驗證階段。

## 漏洞總表

| # | 漏洞 | OWASP Top 10:2025 | 攻擊手法 | 修補 | Writeup |
|---|---|---|---|---|---|
| 01 | Reflected XSS | A05 Injection | 網址參數注入 `<script>` | 輸出編碼（escape） | [01](writeups/01-reflected-xss.md) |
| 02 | SQL Injection（登入繞過） | A05 Injection | `' OR 1=1;-- -` 繞過驗證 | 參數化查詢 | [02](writeups/02-sql-injection.md) |
| 03-1 | 密碼明碼儲存 | A04 Cryptographic Failures | 資料庫外洩即密碼外洩 | scrypt 雜湊 + salt | [03](writeups/03-password-storage_secure-session.md) |
| 03-2 | secret_key 寫死 | A04 Cryptographic Failures | 外洩後可偽造任意 session | 環境變數、fail fast、key 輪換、cookie 屬性 | [03](writeups/03-password-storage_secure-session.md) |
| 04 | IDOR（檢視/新增） | A01 Broken Access Control | 修改 URL 中的 ledger id | 查詢加上 owner 檢查，回 404 | [04](writeups/04-IDOR.md) |
| 05 | 檔案上傳 → Path Traversal → SSTI | A01 / A05 | 上傳 HTML（Stored XSS）、`../` 覆寫模板達成 SSTI、偽造檔案類型 | secure_filename、副檔名白名單、魔數驗證 | [05](writeups/05-file-upload.md) |
| 06 | IDOR（刪除） | A01 Broken Access Control | 修改 entry id 刪除他人資料 | SELECT 階段 JOIN 驗證擁有者 | [06](writeups/06-IDOR-delete.md) |
| 07 | CSRF | A01 Broken Access Control | 惡意頁面自動送出表單 | CSRF token（全域驗證）+ SameSite | [07](writeups/07-CSRF.md) |
| 08 | 暴力破解、User Enumeration | A07 Authentication Failures | Burp Intruder 字典攻擊、註冊頁列舉帳號 | Rate limiting（IP + 帳號、15 分鐘視窗） | [08](writeups/08-login-protection.md) |
| 00 | 全漏洞 Retest | — | Burp Suite 重打所有 payload + 對照組 | — | [00](writeups/00-Burp-retest.md) |

> OWASP 分類為依據漏洞性質的對應，僅供參考。

## 如何執行
> 僅建議在本機執行。

```bash
git clone <repo URL>
cd flask-expense-app-security

# 建立虛擬環境並安裝套件
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 設定 SECRET_KEY（寫進 .env，flask 指令啟動時會自動讀取；.env 已列入 .gitignore）
echo "SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')" > .env

# 初始化資料庫
python3 init_db.py

# 啟動（只綁 127.0.0.1）
flask --app app run
```

開啟 http://127.0.0.1:5000 ，先註冊帳號再登入使用。

## 專案結構
```
├── app.py              # Flask 主程式（已修補版本）
├── schema.sql          # 資料庫結構
├── init_db.py          # 初始化資料庫
├── templates/          # Jinja2 樣板
├── static/uploads/     # 收據上傳目錄（內容不進版控）
└── writeups/           # 00–08 攻防報告與截圖
```

## Roadmap
- [ ] CRUD 補完：帳本與收據的編輯 / 刪除（新端點同樣要做 owner 檢查與 CSRF 防護）
- [ ] 登入防護延伸：CAPTCHA（取代硬性封鎖）
- [ ] Password reset 流程（token 可預測、未過期、Host header injection 等常見漏洞）
- [ ] 部署修補後的版本：HTTPS、`Secure` cookie、安全 header、關閉 debug 模式、secret 管理
