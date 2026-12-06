import base64
import getpass
import json
import os
import subprocess
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

os.chdir(os.path.dirname(os.path.abspath(__file__)))

SRC = "app_src.html"
OUT = "index.html"
ITERATIONS = 200000
REQUIRED = ["pText", "renderPrograms", "parseProgram", "</html>"]
IGNORE = ["app_src.html", "deploy.py"]

TEMPLATE = """<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0f0f12">
<link rel="manifest" href="manifest.json">
<title>CrossFit Log</title>
<style>
  html, body { margin:0; height:100%; background:#0f0f12; }
  * { box-sizing:border-box; font-family:Tahoma,sans-serif; }
  #lock { min-height:100%; display:flex; align-items:center; justify-content:center; padding:20px; color:#f2f2f5; }
  .box { width:100%; max-width:340px; background:#1a1a21; border:1px solid #262632;
         border-radius:18px; padding:24px; text-align:center; }
  h1 { font-size:20px; margin-bottom:16px; color:#ff5a1f; }
  input { width:100%; padding:12px; border-radius:10px; border:1px solid #2c2c38;
          background:#101016; color:#f2f2f5; font-size:15px; text-align:center; }
  button { width:100%; margin-top:12px; padding:12px; border:none; border-radius:12px;
           background:#ff5a1f; color:#111; font-size:15px; cursor:pointer; }
  button:disabled { opacity:.6; }
  .msg { color:#ff8a8a; font-size:13px; margin-top:10px; min-height:18px; word-break:break-word; }
  #app { position:fixed; inset:0; width:100%; height:100%; border:0; display:none; background:#0f0f12; }
</style>
</head>
<body>
<div id="lock">
  <div class="box">
    <h1>CrossFit Log</h1>
    <input id="pw" type="password" placeholder="رمز ورود" autocomplete="current-password">
    <button id="btn">ورود</button>
    <div class="msg" id="msg"></div>
  </div>
</div>
<iframe id="app" sandbox="allow-scripts allow-same-origin allow-modals allow-forms"></iframe>
<script>
const DATA = __DATA__;
const $ = id => document.getElementById(id);
const toBytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function unlock() {
  const pw = $("pw").value;
  $("msg").textContent = "";
  if (!pw) { $("msg").textContent = "رمز را وارد کنید"; return; }
  $("btn").disabled = true;
  $("msg").textContent = "در حال بررسی...";
  try {
    const baseKey = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey(
      { name:"PBKDF2", salt:toBytes(DATA.s), iterations:DATA.n, hash:"SHA-256" },
      baseKey, { name:"AES-GCM", length:256 }, false, ["decrypt"]);
    const plain = await crypto.subtle.decrypt(
      { name:"AES-GCM", iv:toBytes(DATA.i) }, key, toBytes(DATA.c));
    const html = new TextDecoder().decode(plain);
    $("lock").style.display = "none";
    const frame = $("app");
    frame.style.display = "block";
    frame.srcdoc = html;
  } catch (e) {
    console.error(e);
    $("msg").textContent = (e && e.name === "OperationError")
      ? "رمز اشتباه است"
      : "خطا: " + (e && e.message ? e.message : e);
    $("btn").disabled = false;
  }
}

$("btn").addEventListener("click", unlock);
$("pw").addEventListener("keydown", e => { if (e.key === "Enter") unlock(); });
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("sw.js").catch(() => {});
}
</script>
</body>
</html>
"""

def check_source():
    if not os.path.exists(SRC):
        sys.exit(f"فایل {SRC} پیدا نشد.")
    with open(SRC, encoding="utf-8") as f:
        html = f.read()
    missing = [m for m in REQUIRED if m not in html]
    if missing:
        sys.exit(f"{SRC} کامل نیست یا نسخه‌ی قدیمی است. گم‌شده: {', '.join(missing)}")
    lines = html.split("\n")
    cleaned = [l for l in lines if "serviceWorker.register" not in l]
    if len(cleaned) != len(lines):
        with open(SRC, "w", encoding="utf-8") as f:
            f.write("\n".join(cleaned))
        print("خط ثبت Service Worker از app_src.html حذف شد.")
    return "\n".join(cleaned)

def encrypt_app(html):
    pw1 = getpass.getpass("رمز ورود جدید: ")
    pw2 = getpass.getpass("تکرار رمز: ")
    if pw1 != pw2:
        sys.exit("رمزها یکی نیستند.")
    if len(pw1) < 12:
        sys.exit("رمز باید حداقل ۱۲ کاراکتر باشد.")

    salt = os.urandom(16)
    iv = os.urandom(12)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    key = kdf.derive(pw1.encode("utf-8"))
    cipher = AESGCM(key).encrypt(iv, html.encode("utf-8"), None)

    data = {
        "s": base64.b64encode(salt).decode(),
        "i": base64.b64encode(iv).decode(),
        "c": base64.b64encode(cipher).decode(),
        "n": ITERATIONS,
    }
    out = TEMPLATE.replace("__DATA__", json.dumps(data), 1)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(out)
    print(f"{OUT} رمزنگاری و ساخته شد.")

def ensure_gitignore():
    existing = set()
    if os.path.exists(".gitignore"):
        with open(".gitignore", encoding="utf-8") as f:
            existing = {l.strip() for l in f}
    missing = [x for x in IGNORE if x not in existing]
    if missing:
        with open(".gitignore", "a", encoding="utf-8") as f:
            f.write("\n".join(missing) + "\n")
        print(".gitignore به‌روز شد.")

def git(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = (r.stdout + r.stderr).strip()
    if out:
        print(out)
    return r.returncode

def publish():
    if not os.path.isdir(".git"):
        print("Git در این پوشه تنظیم نشده. فایل index.html آماده است.")
        return
    git("git add -A")
    if git("git diff --cached --quiet") == 0:
        print("تغییری برای commit نیست.")
    else:
        git('git commit -m "update app"')
    if git("git push -u origin main") == 0:
        print("\nپوش انجام شد. چند دقیقه بعد صفحه‌ی سایت را با Ctrl+F5 باز کنید.")
    else:
        print("\nپوش انجام نشد. متن خطای بالا را بفرستید.")

def main():
    html = check_source()
    encrypt_app(html)
    ensure_gitignore()
    publish()

if __name__ == "__main__":
    main()