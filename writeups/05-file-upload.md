# 檔案上傳漏洞（收據上傳）

## 漏洞描述
上傳收據時，伺服器完全相信使用者給的檔名與內容，沒做任何驗證

漏洞程式碼：
```python   
    f = request.files["receipt"]
    # ⚠️ 故意的漏洞：完全相信使用者給的檔名
    save_path = os.path.join(UPLOAD_FOLDER, f.filename)
    f.save(save_path)
```

## 成因
不信任邊界。使用者能控制的三樣東西都沒驗證 —— 檔名、副檔名、內容。

static/ 被 Flask 直接公開、且瀏覽器可以透過 Content-Type 決定檔案如何呈現 

## 攻擊步驟

### Stored XSS（上傳惡意 HTML）：上傳 xss.html → 點「查看收據」→ JS 執行
### Payload:

```html
<script>alert(document.cookie)</script>
```

### 上傳

![upload_stored_xss](<images/05-file-upload/upload_stored_xss.png>)

### Result

![stored_xss_success](<images/05-file-upload/stored_xss_success.png>)

XSS 成功!

alert(document.cookie)是空的 → 因為 Flask 的 session cookie 預設帶了一個旗標叫 HttpOnly(cookie 只能透過 HTTP 請求自動帶上，JavaScript 不准讀)，但無法阻止 session riding，因為瀏覽器會自動把 cookie 帶在每個請求上，所以攻擊者不需偷 cookie，也能透過 JS 直接用受害者的身分去呼叫任何 API、讀任何頁面、甚至幫受害者新增/刪除帳本。

#### Reflected XSS vs Stored XSS:

#### Reflected XSS（反射型）：payload 放在網址參數裡，伺服器「反射」回頁面。它沒被存起來，攻擊者每次都要騙受害者點一條特製網址

#### Stored XSS（儲存型 / 持久型）：payload 被存在伺服器上（你的 xss.html 存進了 static/uploads/）。只要有人打開那個連結就會中，攻擊者不用每次騙人。危害通常更大，因為它會「等」受害者上門


### Path Traversal + SSTI：
### 用 curl 把 filename 設成 ../../templates/base.html 做路徑穿越覆寫進/templates 模板；{{ 7*7 }} 印出 49 證明伺服器把上傳的內容當模板執行

### Payload:

```jinja
HACKED by attacker. SSTI test = {{ 7*7 }} {% block content %}{% endblock %}
```
⬆️ 準備好 evil.html (SSTI payload)

```bash
curl -c cookie.txt -d "username=...&password=..." http://127.0.0.1:5000/login
```
⬆️ 先取得 cookie

```bash
curl -b cookie.txt -F 'receipt=@evil.html;filename=../../templates/base.html' http://127.0.0.1:5000/entry/1/receipt
```
### Result
#### (terminal)
![SSTI_success_terminal](images/05-file-upload/SSTI_success_terminal.png)

#### (/ledgers)
 
![SSTI success](<images/05-file-upload/SSTI_success.png>)

### 檔案類型偽造：fake.png(副檔名像圖片、內容不是)
```bash
echo 'not a real image' > fake.png
curl -b cookie.txt -F 'receipt=@fake.png;filename=fake.png' http://127.0.0.1:5000/entry/1/receipt
```

![fake image](<images/05-file-upload/fake_image.png>)

副檔名是攻擊者說了算的。想像有人把一個 HTML 檔命名成 evil.png —— 副檔名是 png、過了白名單，可是內容根本是網頁。所以看檔案本身的前幾個位元組

## 影響
檔案上傳不檢查 → 檔名不過濾（Path Traversal）→ 寫進 templates/ 覆寫模板 → 伺服器把惡意模板當程式執行（SSTI）→ 最終可達 RCE。一個「上傳收據」的小功能，串起來就能接管伺服器

## 修補
### 用 secure_filename 消毒檔名（擋穿越）

### 副檔名白名單（擋 .html）
黑名單（列出禁止的）永遠列不完，攻擊者總能找到你漏掉的或用編碼等方式繞過，用白名單是更安全的做法

### 魔數驗證內容（擋類型偽造）
f.stream.seek(0)：這行容易被忘。讀取會把「游標」移到第 8 個位元組，不倒回開頭的話，等下 f.save() 只會存到後半段（甚至空檔）。

```diff
+from werkzeug.utils import secure_filename
+ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif"}

f = request.files["receipt"]
# 防線1：消毒檔名，去掉 ../ 和怪字元
+filename = secure_filename(f.filename)

# 防線2：檢查副檔名在白名單內
+ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
+if ext not in ALLOWED_EXTENSIONS:
# 錯誤改用 flash 顯示紅字
+   flash("只允許上傳圖片(png/jpg/jpeg/gif)")
+   return redirect(url_for("ledger_detail", ledger_id=entry[1]))

# 防線3：驗證檔案真實內容（魔數），擋「假裝成圖片的檔案」
+header = f.stream.read(8)
+f.stream.seek(0)   # 讀完一定要倒回開頭，否則存檔會是空的
+is_image = (
+   header.startswith(b"\x89PNG\r\n\x1a\n")
+   or header.startswith(b"\xff\xd8\xff")
+   or header.startswith(b"GIF87a")
+   or header.startswith(b"GIF89a")
+)
+if not is_image:
# 錯誤改用 flash 顯示紅字
+   flash("只允許上傳圖片(png/jpg/jpeg/gif)")
+   return redirect(url_for("ledger_detail", ledger_id=entry[1]))

-# ⚠️ 故意的漏洞：完全相信使用者給的檔名
-save_path = os.path.join(UPLOAD_FOLDER, f.filename)
+save_path = os.path.join(UPLOAD_FOLDER, filename)
f.save(save_path)
```

## 驗證
重新攻擊，三個 payload 全部被擋(回應帶 flash 錯誤訊息「只允許上傳圖片」)，正常圖片仍可上傳

### Payload (XSS.html):

```bash
curl -b cookie.txt -F 'receipt=@xss.html;filename=xss.html' http://127.0.0.1:5000/entry/1/receipt
``` 
### Result

![xss_failed](<images/05-file-upload/xss_failed.png>)

### Payload (Path Traversal):
```bash
curl -b cookie.txt -F 'receipt=@evil.html;filename=../../templates/base.html' http://127.0.0.1:5000/entry/1/receipt
```
### Result

![path_travsal_failed](<images/05-file-upload/path_travsal_failed.png>)

### Payload (Fake image upload):
```bash
echo 'not a real image' > fake.png
curl -b cookie.txt -F 'receipt=@fake.png;filename=fake.png' http://127.0.0.1:5000/entry/1/receipt
```
 
### Result

![fake_image_failed](<images/05-file-upload/fake_image_failed.png>)

### 確認正常圖片還能上傳

```bash
curl -b cookie.txt -F 'receipt=@test.png;filename=test.png' http://127.0.0.1:5000/entry/2/receipt
```

### Result
#### (terminal)
![image_upload_success](<images/05-file-upload/image_upload_success.png>)

#### (/ledger/1)
![upload_success](images/05-file-upload/upload_success.png)

## 補充
static/ 同源提供使用者上傳檔，本身就是風險；更穩的做法是放在另一個網域，或回應時加上 `Content-Disposition: attachment` 讓瀏覽器下載而不是直接開啟

錯誤訊息統一化（副檔名和魔數驗證）避免 error disclosure
