import base64
import hashlib
import hmac
import os
import time
import uuid
import jwt
import pyotp
from cryptography.hazmat.primitives import serialization
from flask import Flask, request, redirect, make_response, jsonify, render_template_string

app = Flask(__name__)
ISSUER = os.getenv("ISSUER", "https://localhost:8000")
KEY_ID = os.getenv("KEY_ID", "ntu-idp-key-2026")
PRIVATE_KEY_PATH = os.getenv("PRIVATE_KEY_PATH", "keys/private.pem")
PUBLIC_KEY_PATH = os.getenv("PUBLIC_KEY_PATH", "keys/public.pem")
MAX_ATTEMPTS = int(os.getenv("MAX_LOGIN_ATTEMPTS", "5"))
LOCKOUT_SECONDS = int(os.getenv("LOCKOUT_SECONDS", "60"))

with open(PRIVATE_KEY_PATH, "rb") as f:
    PRIVATE_KEY = serialization.load_pem_private_key(f.read(), password=None)

with open(PUBLIC_KEY_PATH, "rb") as f:
    PUBLIC_KEY = serialization.load_pem_public_key(f.read())

def int_to_b64url(val: int) -> str:
    byte_len = (val.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(val.to_bytes(byte_len, "big")).rstrip(b"=").decode("ascii")

def compute_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

pub_nums = PUBLIC_KEY.public_numbers()
JWKS_PAYLOAD = {
    "keys": [{
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "kid": KEY_ID,
        "n": int_to_b64url(pub_nums.n),
        "e": int_to_b64url(pub_nums.e),
    }]
}

def hash_password(password: str, salt_hex: str | None = None) -> str:
    if salt_hex is None:
        salt_hex = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200_000)
    return f"{salt_hex}${dk.hex()}"

def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, expected_hex = stored_hash.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200_000)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False

USERS = {
    "66132885": {
        "password_hash": hash_password("Password@123"),
        "name": "Phạm Đinh Bảo Phúc",
        "class": "66TTMTT",
        "role": "student",
        "totp_secret": pyotp.random_base32()
    }
}

CLIENTS = {
    "portal-client": {
        "secret": os.getenv("PORTAL_CLIENT_SECRET", "portal-secret-123"),
        "redirect_uri": "https://localhost:8001/callback",
        "name": "Cổng Thông Tin Sinh Viên (App A)"
    },
    "lms-client": {
        "secret": os.getenv("LMS_CLIENT_SECRET", "lms-secret-456"),
        "redirect_uri": "https://localhost:8002/callback",
        "name": "Hệ Thống Quản Lý Học Tập LMS (App B)"
    }
}

FAILED_LOGINS = {}
SSO_SESSIONS = {}
PENDING_MFA = {}
AUTH_CODES = {}      # code -> {username, client_id, nonce, code_challenge, code_challenge_method, exp}
REVOKED_JTIS = set()

@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp

LOGIN_HTML = """
<!DOCTYPE html>
<html lang="vi">
<head><meta charset="utf-8"><title>IdP Đăng Nhập (HTTPS + PKCE)</title>
<style>
  body { font-family: Arial, sans-serif; background: #f1f5f9; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
  .box { background: white; padding: 28px; border-radius: 10px; box-shadow: 0 4px 14px rgba(0,0,0,0.1); width: 400px; }
  h2 { margin-top: 0; color: #0f172a; }
  input { width: 100%; padding: 10px; margin: 8px 0 14px; box-sizing: border-box; border: 1px solid #cbd5e1; border-radius: 6px; }
  button { width: 100%; padding: 10px; background: #1d4ed8; color: white; border: none; border-radius: 6px; font-weight: bold; cursor: pointer; }
  .hint { background: #eff6ff; padding: 10px; border-radius: 6px; font-size: 13px; color: #1e40af; margin-bottom: 12px; }
  .err { color: #dc2626; font-size: 13px; margin-bottom: 10px; font-weight: bold; }
</style></head>
<body>
<div class="box">
  <h2>IdP Đăng Nhập (TLS + PKCE)</h2>
  <p style="font-size:13px;color:#475569;">Ứng dụng: <b>{{ client_name }}</b></p>
  <div class="hint">Tài khoản demo: <b>66132885</b> / <b>Password@123</b><br>PKCE S256 được bật bắt buộc cho luồng Authorization Code.</div>
  {% if error %}<div class="err">{{ error }}</div>{% endif %}
  <form method="POST" action="/login">
    <input type="hidden" name="client_id" value="{{ client_id }}">
    <input type="hidden" name="redirect_uri" value="{{ redirect_uri }}">
    <input type="hidden" name="state" value="{{ state }}">
    <input type="hidden" name="nonce" value="{{ nonce }}">
    <input type="hidden" name="code_challenge" value="{{ code_challenge }}">
    <input type="hidden" name="code_challenge_method" value="{{ code_challenge_method }}">
    <label>Tên đăng nhập (MSSV)</label>
    <input type="text" name="username" required>
    <label>Mật khẩu</label>
    <input type="password" name="password" required>
    <button type="submit">Xác thực mật khẩu</button>
  </form>
</div>
</body></html>
"""

MFA_HTML = """
<!DOCTYPE html>
<html lang="vi">
<head><meta charset="utf-8"><title>IdP - Xác thực MFA</title>
<style>
  body { font-family: Arial, sans-serif; background: #f1f5f9; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
  .box { background: white; padding: 28px; border-radius: 10px; box-shadow: 0 4px 14px rgba(0,0,0,0.1); width: 400px; }
  h2 { margin-top: 0; color: #b45309; }
  input { width: 100%; padding: 10px; margin: 8px 0 14px; box-sizing: border-box; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 18px; letter-spacing: 4px; text-align: center; }
  button { width: 100%; padding: 10px; background: #d97706; color: white; border: none; border-radius: 6px; font-weight: bold; cursor: pointer; }
  .otp-box { background: #fef3c7; padding: 10px; border-radius: 6px; font-size: 13px; color: #92400e; margin-bottom: 12px; }
  .err { color: #dc2626; font-size: 13px; margin-bottom: 10px; font-weight: bold; }
</style></head>
<body>
<div class="box">
  <h2>Xác thực bước 2 (TOTP MFA)</h2>
  <div class="otp-box">
    <b>Hỗ trợ kiểm thử lab:</b> TOTP Secret hiện tại là <code>{{ totp_secret }}</code> (mã 6 chữ số đổi mỗi 30s). Vui lòng tự nhập mã OTP hợp lệ.
  </div>
  {% if error %}<div class="err">{{ error }}</div>{% endif %}
  <form method="POST" action="/mfa">
    <input type="hidden" name="pre_auth_id" value="{{ pre_auth_id }}">
    <label>Nhập mã OTP 6 chữ số</label>
    <input type="text" name="otp" maxlength="6" autocomplete="one-time-code" required>
    <button type="submit">Xác nhận OTP & Cấp Code</button>
  </form>
</div>
</body></html>
"""

@app.route("/.well-known/jwks.json")
def jwks():
    return jsonify(JWKS_PAYLOAD)

@app.route("/authorize")
def authorize():
    client_id = request.args.get("client_id", "")
    redirect_uri = request.args.get("redirect_uri", "")
    state = request.args.get("state", "")
    nonce = request.args.get("nonce", "")
    code_challenge = request.args.get("code_challenge", "")
    code_challenge_method = request.args.get("code_challenge_method", "")

    client = CLIENTS.get(client_id)
    if not client or client["redirect_uri"] != redirect_uri:
        return "Invalid client_id or redirect_uri", 400

    # Require PKCE S256
    if not code_challenge or code_challenge_method != "S256":
        return "PKCE S256 (code_challenge & code_challenge_method=S256) is required", 400

    sso_sid = request.cookies.get("idp_sso_session")
    if sso_sid and sso_sid in SSO_SESSIONS:
        username = SSO_SESSIONS[sso_sid]["username"]
        code = str(uuid.uuid4())
        AUTH_CODES[code] = {
            "username": username,
            "client_id": client_id,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
            "exp": time.time() + 60
        }
        return redirect(f"{redirect_uri}?code={code}&state={state}")

    return render_template_string(
        LOGIN_HTML,
        client_name=client["name"],
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
        nonce=nonce,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        error=None
    )

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    client_id = request.form.get("client_id", "")
    redirect_uri = request.form.get("redirect_uri", "")
    state = request.form.get("state", "")
    nonce = request.form.get("nonce", "")
    code_challenge = request.form.get("code_challenge", "")
    code_challenge_method = request.form.get("code_challenge_method", "")

    now = time.time()
    rec = FAILED_LOGINS.get(username)
    if rec and rec.get("locked_until", 0) > now:
        wait_sec = int(rec["locked_until"] - now)
        client = CLIENTS.get(client_id, {"name": client_id})
        return render_template_string(
            LOGIN_HTML,
            client_name=client["name"],
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            error=f"Tài khoản tạm khóa do đăng nhập sai nhiều lần. Thử lại sau {wait_sec}s."
        )

    user = USERS.get(username)
    if not user or not verify_password(password, user["password_hash"]):
        count = (rec["count"] + 1) if rec else 1
        locked_until = now + LOCKOUT_SECONDS if count >= MAX_ATTEMPTS else 0
        FAILED_LOGINS[username] = {"count": count, "locked_until": locked_until}
        client = CLIENTS.get(client_id, {"name": client_id})
        msg = "Sai tên đăng nhập hoặc mật khẩu!"
        if locked_until > 0:
            msg = f"Đã nhập sai {count} lần. Tài khoản bị khóa tạm thời {LOCKOUT_SECONDS}s."
        return render_template_string(
            LOGIN_HTML,
            client_name=client["name"],
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            error=msg
        )

    FAILED_LOGINS.pop(username, None)
    pre_auth_id = str(uuid.uuid4())
    PENDING_MFA[pre_auth_id] = {
        "username": username,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method,
        "exp": now + 180
    }
    return render_template_string(MFA_HTML, pre_auth_id=pre_auth_id, totp_secret=user["totp_secret"], error=None)

@app.route("/mfa", methods=["POST"])
def mfa():
    pre_auth_id = request.form.get("pre_auth_id", "")
    otp = request.form.get("otp", "").strip()
    ctx = PENDING_MFA.get(pre_auth_id)
    if not ctx or ctx["exp"] < time.time():
        PENDING_MFA.pop(pre_auth_id, None)
        return "Phiên MFA hết hạn hoặc không hợp lệ", 400

    user = USERS[ctx["username"]]
    totp = pyotp.TOTP(user["totp_secret"])
    if not totp.verify(otp, valid_window=1):
        return render_template_string(MFA_HTML, pre_auth_id=pre_auth_id, totp_secret=user["totp_secret"], error="Mã OTP không đúng hoặc đã hết hạn!")

    PENDING_MFA.pop(pre_auth_id, None)
    sso_sid = str(uuid.uuid4())
    SSO_SESSIONS[sso_sid] = {"username": ctx["username"], "created_at": time.time()}

    code = str(uuid.uuid4())
    AUTH_CODES[code] = {
        "username": ctx["username"],
        "client_id": ctx["client_id"],
        "nonce": ctx["nonce"],
        "code_challenge": ctx["code_challenge"],
        "code_challenge_method": ctx["code_challenge_method"],
        "exp": time.time() + 60
    }

    resp = make_response(redirect(f"{ctx['redirect_uri']}?code={code}&state={ctx['state']}"))
    resp.set_cookie("idp_sso_session", sso_sid, httponly=True, samesite="Lax", secure=True)
    return resp

@app.route("/token", methods=["POST"])
def token():
    data = request.form or request.json or {}
    code = data.get("code", "")
    client_id = data.get("client_id", "")
    client_secret = data.get("client_secret", "")
    code_verifier = data.get("code_verifier", "")

    client = CLIENTS.get(client_id)
    if not client or not hmac.compare_digest(client["secret"], client_secret):
        return jsonify({"error": "invalid_client"}), 401

    auth_data = AUTH_CODES.pop(code, None)
    if not auth_data or auth_data["client_id"] != client_id or auth_data["exp"] < time.time():
        return jsonify({"error": "invalid_grant"}), 400

    # Verify PKCE code_verifier against stored code_challenge (S256)
    if not code_verifier or not hmac.compare_digest(compute_s256_challenge(code_verifier), auth_data["code_challenge"]):
        return jsonify({"error": "invalid_grant", "error_description": "PKCE code_verifier verification failed"}), 400

    username = auth_data["username"]
    user = USERS[username]
    now = int(time.time())

    id_token = jwt.encode({
        "jti": str(uuid.uuid4()),
        "iss": ISSUER,
        "sub": username,
        "aud": client_id,
        "name": user["name"],
        "class": user["class"],
        "nonce": auth_data["nonce"],
        "iat": now,
        "exp": now + 300
    }, PRIVATE_KEY, algorithm="RS256", headers={"kid": KEY_ID})

    access_token = jwt.encode({
        "jti": str(uuid.uuid4()),
        "iss": ISSUER,
        "sub": username,
        "aud": "ntu-resource-api",
        "scope": "grades:read courses:read",
        "role": user["role"],
        "iat": now,
        "exp": now + 300
    }, PRIVATE_KEY, algorithm="RS256", headers={"kid": KEY_ID})

    return jsonify({
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token,
        "access_token": access_token
    })

@app.route("/revoke", methods=["POST"])
def revoke_token():
    data = request.json or request.form or {}
    jti = data.get("jti", "").strip()
    if not jti:
        return jsonify({"error": "missing_jti"}), 400
    REVOKED_JTIS.add(jti)
    return jsonify({"status": "revoked", "jti": jti})

@app.route("/is-revoked/<jti>")
def is_revoked(jti):
    return jsonify({"jti": jti, "revoked": jti in REVOKED_JTIS})

@app.route("/logout")
def logout():
    sso_sid = request.cookies.get("idp_sso_session")
    if sso_sid:
        SSO_SESSIONS.pop(sso_sid, None)
    post_logout_redirect = request.args.get("post_logout_redirect_uri", "/")
    resp = make_response(redirect(post_logout_redirect))
    resp.delete_cookie("idp_sso_session", secure=True)
    return resp
