# CTFshow — Multi-Layer Base64 Decoding

![CTF](https://img.shields.io/badge/CTF-ctf.show-blue)
![Category](https://img.shields.io/badge/Category-Web%20%2F%20Reverse-orange)
![Difficulty](https://img.shields.io/badge/Difficulty-Medium-yellow)
![Flag](https://img.shields.io/badge/Flag-CTF%7Bbase64__brute__force__success%7D-brightgreen)

## Table of Contents

- [Overview](#overview)
- [Reconnaissance](#reconnaissance)
- [Reverse Engineering](#reverse-engineering)
- [Exploitation](#exploitation)
- [Flag](#flag)
- [Key Takeaways](#key-takeaways)

---

## Overview

The challenge presents an Admin login page with the username fixed to `admin`. The goal is to recover the correct password and retrieve the flag from `check.php`.

**Skills required:**
- Client-side JavaScript reverse engineering
- Multi-step Base64 chain reversal
- HTTP request forgery (User-Agent bypass)

---

## Reconnaissance

Inspecting the page source reveals that all validation logic is exposed in the frontend JavaScript:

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

The user's input is transformed through 5 steps and compared against a hardcoded ciphertext. If they match, the form is submitted to `check.php`; otherwise `e.preventDefault()` blocks submission.

---

## Reverse Engineering

### Forward Transformation

| Step | Operation | Description |
|:----:|-----------|-------------|
| 1 | `btoa(input)` | Base64-encode the raw input |
| 2 | `btoa(result + 'xH7jK').slice(3)` | Append salt, encode, drop first 3 chars |
| 3 | `btoa(result.reversed)` | Reverse the string, then encode |
| 4 | `btoa('aB3' + result + 'qW9').substr(2)` | Wrap with known strings, encode, drop first 2 chars |
| 5 | `btoa(result) === correctPassword` | Final comparison |

### Step-by-Step Reversal

#### Step 5 → encoded4

```python
encoded4 = atob("SXpVRlF4TTFVelJtdFNSazB3VTJ4U1UwNXFSWGRVVlZrOWNWYzU=")
# => "IzUFQxM1UzRmtSRk0wU2xSU05qRXdUVVk9cVc5"
```

#### Step 4 → encoded3

`encoded4 = btoa('aB3' + encoded3 + 'qW9').substr(2)` drops the first 2 characters of the Base64 output.

Key insight: the string always begins with `'aB3'` (`0x61 0x42 0x33`). Grouping those bytes into Base64 yields a fixed prefix:

```
'a'(0x61) 'B'(0x42) '3'(0x33)
  → 011000 010100 001000 110011
  → indices 24, 20, 8, 51  →  Y, U, I, z
```

So `btoa('aB3' + ...)` always starts with `"YUIz..."`, and `.substr(2)` removes `"YU"`. To reverse, prepend `"YU"` back before decoding:

```python
raw = atob("YU" + encoded4)   # => 'aB3' + encoded3 + 'qW9'
encoded3 = raw[3:-3]           # strip known prefix and suffix
```

#### Step 3 → encoded2

```python
encoded2 = atob(encoded3)[::-1]   # decode, then reverse
```

#### Step 2 → encoded1 (prefix enumeration)

`encoded2 = btoa(encoded1 + 'xH7jK').slice(3)` removes the first 3 Base64 characters, which are determined by the first bytes of `encoded1` — an unknown quantity.

We enumerate all `64³ = 262,144` possible Base64 prefixes, filtering for results that:
1. End with the known salt `'xH7jK'`
2. Have a valid Base64 string before the salt (i.e., `encoded1`)

```python
from itertools import product
import base64

B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

for c0, c1, c2 in product(B64, repeat=3):
    try:
        decoded = base64.b64decode(c0 + c1 + c2 + encoded2 + "==").decode("latin-1")
        if decoded.endswith("xH7jK"):
            encoded1 = decoded[:-5]
            password = base64.b64decode(encoded1).decode("latin-1")
            print(f"[+] Found! password = {repr(password)}")
            break
    except Exception:
        pass
```

#### Step 1 → raw password

```
encoded1 = "A0E3MzE2"
password  = atob("A0E3MzE2") = '\x03A7316'
```

The password starts with a non-printable ETX control character (`0x03`) — impossible to type in a browser input field, which is why we need to send the request manually.

### Complete Reversal Script

<details>
<summary>Click to expand full Python script</summary>

```python
import base64
from itertools import product

def atob(s):
    return base64.b64decode(s + "==").decode("latin-1")

correct = "SXpVRlF4TTFVelJtdFNSazB3VTJ4U1UwNXFSWGRVVlZrOWNWYzU="

# Reverse step 5
encoded4 = atob(correct)

# Reverse step 4: 'aB3' prefix → base64 starts with "YUIz", substr(2) drops "YU"
raw = atob("YU" + encoded4)
assert raw.startswith("aB3") and raw.endswith("qW9")
encoded3 = raw[3:-3]

# Reverse step 3: decode then reverse
encoded2 = atob(encoded3)[::-1]

# Reverse step 2: brute-force the 3 unknown prefix characters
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

# Forward verification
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

## Exploitation

Sending the correct password directly to `check.php` hits a second obstacle:

```
Invalid User-Agent
You must use "ctf-show-brower" browser to access this page
```

> Note the intentional typo: `brower` instead of `browser`.

Since the password contains a non-printable byte and the User-Agent must be spoofed, we bypass both restrictions with a simple Python script:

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

## Key Takeaways

| Technique | How it was applied |
|-----------|-------------------|
| Fixed-prefix Base64 property | `'aB3'` always encodes to `"YUIz..."` — used to recover the 2 chars dropped by `.substr(2)` without guessing |
| Brute-force with known suffix | `64³` enumeration filtered by the known salt `'xH7jK'` — fast and deterministic |
| Non-printable byte in password | Base64 decoding can yield control characters; a browser can't type them, but a script can send them |
| User-Agent whitelist bypass | Server-side string check trivially bypassed by setting the header in a script |

### The Core Lesson

> **Never trust client-side validation.** No matter how obfuscated the JavaScript is, the source is always visible to the attacker. Any secret embedded in frontend code — passwords, keys, logic — must be considered compromised. Real security belongs on the server.
