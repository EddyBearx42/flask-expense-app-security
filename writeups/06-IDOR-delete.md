# IDOR on Delete

## 漏洞描述：
### IDOR
漏洞程式碼：
```python
# DELETE 只用 WHERE id = ?、沒 owner 檢查
    entry = conn.execute(
        "SELECT ledger_id FROM entries WHERE id = ?",
        (entry_id,)
    ).fetchone()

    if entry is None:
        conn.close()
        return "查無項目", 404

    conn.execute(
        "DELETE FROM entries WHERE id = ?",(entry_id,)
    )
```
## 成因
伺服器沒驗資源存取權限，這次出現在刪除端點


## 攻擊過程：


![entry_18](<images/06-IDOR-delete/entry_18.png>)

### 攻擊前提
這裡可以透過開發者工具看表單 action 得知 entry id

現實中攻擊者不需要事先知道 id，因為可以用工具直接列舉

### Payload:
```bash
curl -c cookie.txt -d "username=...&password=..." http://127.0.0.1:5000/login
```
⬆️先取得 cookie(非 victim 帳號)

```bash
curl -b cookie.txt -X POST http://127.0.0.1:5000/entry/18/delete
```
### Result

![IDOR(delete)_success](<images/06-IDOR-delete/IDOR(delete)_success.png>)

這邊伺服器還存在情報洩漏：redirect 的 /ledger/3 還透露這筆項目屬於哪本帳本

![IDOR_result](<images/06-IDOR-delete/IDOR_result.png>)

可以看到 entry 18(手機)被成功刪除了

## 修補
把擁有者檢查放在 SELECT 階段（JOIN ledgers，WHERE 同時比對 id 和 owner_id），查不到回 404

(原本想在 DELETE 直接 JOIN ledgers 做檢查，但 SQLite 的 DELETE 不支援 JOIN，所以改成在 SELECT 階段先驗擁有者，確認後 DELETE 再單純用 id)

```diff
# DELETE 只用 WHERE id = ?、沒 owner 檢查
-entry = conn.execute(
-        "SELECT ledger_id FROM entries WHERE id = ?",
-        (entry_id,)
-    ).fetchone()

# 檢查擁有者
+entry = conn.execute(
+        """SELECT ledger_id FROM entries
+        JOIN ledgers ON entries.ledger_id = ledgers.id 
+        WHERE entries.id = ? AND ledgers.owner_id = ?""",
+        (entry_id, session["user_id"])
+    ).fetchone()

if entry is None:
        conn.close()
        return "查無項目", 404

    conn.execute(
        "DELETE FROM entries WHERE id = ?",(entry_id,)
    )
```

## 驗證：
### curl 刪別人回 404、刪自己正常

![entry_19](<images/06-IDOR-delete/entry_19.png>)

這次選擇 entry 19(薪水)做測試

### Payload
```bash
curl -b cookie.txt -X POST http://127.0.0.1:5000/entry/19/delete
```

### Result
> 註：以下 IDOR 驗證是在加上 CSRF token 之前測的；最終版本因為多了 CSRF 防護，未帶 token 的 POST 會先回 403

![IDOR_failed](<images/06-IDOR-delete/IDOR_failed.png>)

![delete_failed](<images/06-IDOR-delete/delete_failed.png>)

刪除失敗!

### 確認刪除功能正常

```bash
curl -c "victim's_cookie.txt" -d "username=victim&password=..." http://127.0.0.1:5000/login
curl -b "victim's_cookie.txt" -X POST http://127.0.0.1:5000/entry/19/delete
```

⬆️ 登入 victim 帳號刪除 entry 19(薪水)

### Result

![delete_success](<images/06-IDOR-delete/delete_success.png>)

![delete_success_result](<images/06-IDOR-delete/delete_success_result.png>)

刪除成功!

## 心得／防禦原則：
IDOR 的本質是「缺少授權檢查」，跟 id 猜不猜得到無關；就算改用很長的隨機 id（UUID） 只是 security by obscurity，不是真的修補。每個 CRUD 端點都要獨立做 owner 檢查。
