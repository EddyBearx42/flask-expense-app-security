# Reflected XSS：/hello 頁面
![hello 頁面](<images/01-reflected-xss/hello頁面.png>)

漏洞程式碼：
```python
@app.route("/hello")
def hello():
    name = request.args.get("name", "陌生人")
    return f"<p>你好，{name}！</p>"
```
## 漏洞描述
`/hello` 把網址參數 `name` 直接嵌進 HTML 回應，可被注入惡意腳本

## 成因
使用者輸入沒有經過安全處理直接 return html 給瀏覽器，導致瀏覽器分不清使用者資料和程式碼

## 攻擊過程
1. 在 name 輸入 `<b>test</b>` 做測試

 `http://127.0.0.1:5000/hello?name=<b>test</b>`

 ![粗體測試成功](<images/01-reflected-xss/粗體測試成功.png>)

執行成功！(字體變粗)

2. 測試 alert()

`http://127.0.0.1:5000/hello?name=<script>alert('xss')</script>`

![XSS 彈窗](<images/01-reflected-xss/XSS彈窗.png>)

視窗彈出成功！

## 影響
攻擊者可以透過 reflected XSS，傳送帶有惡意 payload 的連結給目標，目標點開後，瀏覽器就會執行攻擊者寫好的 script，可以用來竊取未設 HttpOnly 的 cookie(Session Hijacking)、以受害者身分在網站上做任何操作、竄改頁面內容做釣魚...等(需要誘騙受害者點擊連結)

## 修補方式
用 markupsafe 套件裡的 escape() 對輸入字元做輸出編碼(output encoding)

> 實務上更常見的做法是改用 Jinja 樣板(render_template)，它預設會自動跳脫變數

```diff
  name = request.args.get("name", "陌生人")
- return f"<p>你好，{name}！</p>"
+ safe_name = escape(name)
+ return f"<p>你好，{safe_name}！</p>"
```

## 驗證
用 `<script>alert('xss')</script>` 做測試
`http://127.0.0.1:5000/hello?name=<script>alert('xss')</script>`

![驗證結果](<images/01-reflected-xss/驗證結果.png>)

修補成功，使用者的輸入被安全處理

查看原始碼可以看到危險字元被轉換為 HTML entity
`&lt; = less than，小於符號 <`
`&gt; = greater than，大於符號 >`
`&#39; = 單引號 '`

![修補後的原始碼](<images/01-reflected-xss/原始碼.png>)
