# CTFshow — Base64 多层嵌套解码

![CTF](https://img.shields.io/badge/CTF-ctf.show-blue)
![Category](https://img.shields.io/badge/Category-Web%20%2F%20Reverse-orange)
![Difficulty](https://img.shields.io/badge/Difficulty-Medium-yellow)
![Flag](https://img.shields.io/badge/Flag-CTF%7Bbase64__brute__force__success%7D-brightgreen)

## 目录

- [题目概述](#题目概述)
- [侦察](#侦察)
- [逆向分析](#逆向分析)
- [漏洞利用](#漏洞利用)
- [Flag](#flag)
- [总结与收获](#总结与收获)

---

## 题目概述

打开页面是一个 Admin 登录框，用户名固定为 `admin`，需要找到正确密码登录后获取 Flag。

题目考点：
- 客户端 JavaScript 逆向
- 多步 Base64 变换的逆向还原
- HTTP 请求伪造（User-Agent 绕过）

---

## 侦察

查看页面源码，发现所有验证逻辑暴露在前端 JavaScript 中：

```javascript
const correctPassword = "SXpVRlF4TTFVelJtdFNSazB3VTJ4U1UwNXFSWGRVVlZrOWNWYzU=";

function validatePassword(input) {
    let encoded = btoa(input);                               // Step 1
    encoded = btoa(encoded + 'xH7jK').slice(3);              // Step 2
    encoded = btoa(encoded.split('').reverse().join(''));     // Step 3
    encoded = btoa('aB3' + encoded + 'qW9').substr(2);       // Step 4
    return btoa(encoded) === correctPassword;                 // Step 5
}
```

逻辑：用户输入经过 5 步 Base64 变换后与密文比对，匹配才放行表单提交。

---

## 逆向分析

### 正向变换梳理

| 步骤 | 操作 | 说明 |
|:----:|------|------|
| 1 | `btoa(input)` | 对输入做 Base64 编码 |
| 2 | `btoa(result + 'xH7jK').slice(3)` | 拼接盐值再编码，截去前 3 字符 |
| 3 | `btoa(result.reversed)` | 字符串翻转后编码 |
| 4 | `btoa('aB3' + result + 'qW9').substr(2)` | 拼接前后缀再编码，截去前 2 字符 |
| 5 | `btoa(result) === correctPassword` | 最终比对 |

### 逐步逆推

#### Step 5 → encoded4

```python
encoded4 = atob("SXpVRlF4TTFVelJtdFNSazB3VTJ4U1UwNXFSWGRVVlZrOWNWYzU=")
# => "IzUFQxM1UzRmtSRk0wU2xSU05qRXdUVVk9cVc5"
```

#### Step 4 → encoded3

`encoded4 = btoa('aB3' + encoded3 + 'qW9').substr(2)` 截去了 base64 输出的前 2 字符。

关键观察：字符串固定以 `'aB3'` 开头，其 ASCII 字节为 `0x61 0x42 0x33`，Base64 分组后输出固定以 `"YUIz"` 开头，`.substr(2)` 恰好截去 `"YU"`：

```
'a'(0x61) 'B'(0x42) '3'(0x33)
  → 011000 010100 001000 110011
  → 24, 20, 8, 51  →  Y, U, I, z
```

因此逆推时在 `encoded4` 前补回 `"YU"` 再解码，去掉首尾已知字符串即可还原 `encoded3`：

```python
raw = atob("YU" + encoded4)        # => 'aB3' + encoded3 + 'qW9'
encoded3 = raw[3:-3]               # 去掉 'aB3' 和 'qW9'
```

#### Step 3 → encoded2

```python
encoded2 = atob(encoded3)[::-1]    # 解码后反转
```

#### Step 2 → encoded1（枚举前缀）

`encoded2 = btoa(encoded1 + 'xH7jK').slice(3)` 截去了前 3 字符，这 3 字符由 `encoded1` 的前几个字节决定，是未知量。

枚举全部 `64³ = 262,144` 种 Base64 字符前缀，找到使解码结果以 `'xH7jK'` 结尾、且去掉后缀后能被合法解码的组合：

```python
from itertools import product
import base64

B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

for c0, c1, c2 in product(B64, repeat=3):
    try:
        candidate = c0 + c1 + c2 + encoded2
        decoded = base64.b64decode(candidate + "==").decode("latin-1")
        if decoded.endswith("xH7jK"):
            encoded1 = decoded[:-5]
            password = base64.b64decode(encoded1).decode("latin-1")
            print(f"[+] Found! password = {repr(password)}")
            break
    except Exception:
        pass
```

#### Step 1 → 原始密码

```
encoded1 = "A0E3MzE2"
password  = atob("A0E3MzE2") = '\x03A7316'
```

密码首字节为不可打印控制字符 `0x03`（ETX），这也是为何无法在浏览器中直接输入。

### 完整逆向脚本

<details>
<summary>点击展开完整 Python 脚本</summary>

```python
import base64
from itertools import product

def atob(s):
    return base64.b64decode(s + "==").decode("latin-1")

correct = "SXpVRlF4TTFVelJtdFNSazB3VTJ4U1UwNXFSWGRVVlZrOWNWYzU="

# Step 5 逆
encoded4 = atob(correct)

# Step 4 逆：'aB3' 前缀决定 base64 开头为 "YUIz"，substr(2) 截去 "YU"
raw = atob("YU" + encoded4)
assert raw.startswith("aB3") and raw.endswith("qW9")
encoded3 = raw[3:-3]

# Step 3 逆：解码后反转
encoded2 = atob(encoded3)[::-1]

# Step 2 逆：枚举 3 字符前缀
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
password = None
for c0, c1, c2 in product(B64, repeat=3):
    try:
        decoded = base64.b64decode(c0 + c1 + c2 + encoded2 + "==").decode("latin-1")
        if decoded.endswith("xH7jK"):
            encoded1 = decoded[:-5]
            password = base64.b64decode(encoded1).decode("latin-1")
            break
    except Exception:
        pass

print(f"[+] Password: {repr(password)}")

# 正向验证
def btoa(s):
    return base64.b64encode(s.encode("latin-1")).decode()

e = btoa(password)
e = btoa(e + "xH7jK")[3:]
e = btoa(e[::-1])
e = btoa("aB3" + e + "qW9")[2:]
assert btoa(e) == correct, "Verification failed!"
print("[+] Verified OK")
```

</details>

---

## 漏洞利用

将密码正确 POST 到 `check.php` 时，遇到第二个障碍：

```
Invalid User-Agent
You must use "ctf-show-brower" browser to access this page
```

> 注意拼写是 `brower`（而非 `browser`），这是故意设置的陷阱。

用 Python 直接构造请求，伪造 User-Agent 并携带含控制字符的密码：

```python
import urllib.request, urllib.parse, ssl

password = '\x03A7316'
data = urllib.parse.urlencode({
    'username': 'admin',
    'password': password
}).encode('latin-1')

req = urllib.request.Request(
    'https://<target>/check.php',
    data=data,
    headers={
        'User-Agent': 'ctf-show-brower',
        'Content-Type': 'application/x-www-form-urlencoded',
    }
)

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

with urllib.request.urlopen(req, context=ctx) as resp:
    print(resp.read().decode())
```

---

## Flag

```
CTF{base64_brute_force_success}
```

---

## 总结与收获

### 考点拆解

| 考点 | 技巧 |
|------|------|
| `.slice(3)` / `.substr(2)` 截断逆向 | 利用已知前缀（`'aB3'`）的 Base64 输出固定特征，直接推算被截去的字符 |
| 枚举未知前缀 | 64³ 暴力枚举 + 已知后缀 `'xH7jK'` 过滤，快速定位 |
| 控制字符密码 | Base64 解码结果可包含不可打印字节，浏览器输入框无法输入，需脚本发包 |
| User-Agent 白名单 | 服务端限制不影响脚本请求，直接伪造绕过 |

### 核心教训

> **客户端校验永远不可信。** 无论 JS 逻辑多复杂，源码对用户完全可见，逆向只是时间问题。真正的安全验证必须在服务端完成。
