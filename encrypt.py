import base64
import getpass
import json
import os
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SRC = "app_src.html"
OUT = "index.html"
ITERATIONS = 200000

TEMPLATE = """<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0f0f12">
<link rel="manifest" href="manifest.json">
<title>CrossFit Log</title>
<style>
  * { box-sizing:border-box; font-family:Tahoma,sans-serif; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         background:#0f0f12; color:#f2f2f5; padding:20px; }
  .box { width:100%; max-width:340px; background:#1a1a21; border:1px solid #262632;
         border-radius:18px; padding:24px; text-align:center; }
  h1 { font-size:20px; margin-bottom:16px; color:#ff5a1f; }
  input { width:100%; padding:12px; border-radius:10px; border:1px solid #2c2c38;
          background:#101016; color:#f2f2f5; font-size:15px; text-align:center; }
  button { width:100%; margin-top:12px; padding:12px; border:none; border-radius:12px;
           background:#ff5a1f; color:#111; font-size:15px; cursor:pointer; }
  button:disabled { opacity:.6; }
  .err { color:#ff8a8a; font-size:13px; margin-top:10px; min-height:18px; }
</style>
</head>
<body>
<div class="box">
  <h1>CrossFit Log</h1>
  <input id="pw" type="password" placeholder="رمز ورود" autocomplete="current-password">
  <button id="btn" onclick="unlock()">ورود</button>
  <div class="err" id="err"></div>
</div>
<script>
const DATA = __DATA__;

const toBytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function unlock() {
  const btn = document.getElementById("btn");
  const err = document.getElementById("err");
  const pw = document.getElementById("pw").value;
  if (!pw) { err.textContent = "رمز را وارد کنید"; return; }
  btn.disabled = true; err.textContent = "در حال بررسی...";
  try {
    const baseKey = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey(
      { name:"PBKDF2", salt:toBytes(DATA.s), iterations:DATA.n, hash:"SHA-256" },
      baseKey, { name:"AES-GCM", length:256 }, false, ["decrypt"]);
    const plain = await crypto.subtle.decrypt(
      { name:"AES-GCM", iv:toBytes(DATA.i) }, key, toBytes(DATA.c));
    const html = new TextDecoder().decode(plain);
    document.open(); document.write(html); document.close();
  } catch (e) {
    err.textContent = "رمز اشتباه است";
    btn.disabled = false;
  }
}

document.getElementById("pw").addEventListener("keydown", e => {
  if (e.key === "Enter") unlock();
});
</script>
</body>
</html>
"""

def derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))

def main():
    if not os.path.exists(SRC):
        print(f"فایل {SRC} پیدا نشد.")
        sys.exit(1)

    with open(SRC, "r", encoding="utf-8") as f:
        plaintext = f.read().encode("utf-8")

    pw1 = getpass.getpass("رمز جدید را وارد کنید: ")
    pw2 = getpass.getpass("دوباره وارد کنید: ")
    if pw1 != pw2:
        print("رمزها یکی نیستند.")
        sys.exit(1)
    if len(pw1) < 12:
        print("رمز باید حداقل ۱۲ کاراکتر باشد.")
        sys.exit(1)

    salt = os.urandom(16)
    iv = os.urandom(12)
    key = derive_key(pw1, salt, ITERATIONS)
    ciphertext = AESGCM(key).encrypt(iv, plaintext, None)

    data = {
        "s": base64.b64encode(salt).decode(),
        "i": base64.b64encode(iv).decode(),
        "c": base64.b64encode(ciphertext).decode(),
        "n": ITERATIONS,
    }
    html = TEMPLATE.replace("__DATA__", json.dumps(data))

    with open(OUT, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"انجام شد: {OUT} ساخته شد.")

if __name__ == "__main__":
    main()