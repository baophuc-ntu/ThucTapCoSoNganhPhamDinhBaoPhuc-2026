import base64
import hashlib
import os
import secrets
import uuid
import jwt
import requests
from flask import Flask, session, redirect, request, render_template_string

app = Flask(__name__)
app.secret_key = os.getenv("APP_SECRET", "change-this-secret-in-env")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = True

APP_TITLE = "Ứng dụng B: Hệ Thống LMS (HTTPS + PKCE - Port 8002)"
OTHER_APP_NAME = "Ứng dụng A: Cổng Sinh Viên"
OTHER_APP_URL = "https://localhost:8001"
PORT = 8002

IDP_PUBLIC_URL = os.getenv("IDP_PUBLIC_URL", "https://localhost:8000")
IDP_INTERNAL_URL = os.getenv("IDP_INTERNAL_URL", "https://idp:8000")
API_GATEWAY_URL = os.getenv("API_GATEWAY_URL", "https://api_gateway:8003")
CA_BUNDLE_PATH = os.getenv("CA_BUNDLE_PATH", "/app/certs/ca.crt")
CLIENT_ID = os.getenv("CLIENT_ID", "lms-client")
CLIENT_SECRET = os.getenv("CLIENT_SECRET", "lms-secret-456")
REDIRECT_URI = os.getenv("REDIRECT_URI", "https://localhost:8002/callback")

def verify_arg() -> str | bool:
    return CA_BUNDLE_PATH if CA_BUNDLE_PATH and os.path.exists(CA_BUNDLE_PATH) else True

def generate_pkce_pair() -> tuple[str, str]:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge

@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp

def verify_id_token_with_jwks(id_token: str, expected_nonce: str) -> dict:
    jwks_url = f"{IDP_INTERNAL_URL}/.well-known/jwks.json"
    sess = requests.Session()
    sess.verify = verify_arg()
    jwks_client = jwt.PyJWKClient(jwks_url, session=sess)
    signing_key = jwks_client.get_signing_key_from_jwt(id_token)
    claims = jwt.decode(
        id_token,
        signing_key.key,
        algorithms=["RS256"],
        audience=CLIENT_ID,
        issuer=IDP_PUBLIC_URL
    )
    if claims.get("nonce") != expected_nonce:
        raise jwt.InvalidTokenError("Nonce không khớp với phiên đăng nhập")
    return claims

INDEX_HTML = """
<!DOCTYPE html>
<html lang="vi">
<head><meta charset="utf-8"><title>{{ title }}</title>
<style>
  body { font-family: Arial, sans-serif; background: #f8fafc; margin: 0; padding: 30px; }
  .card { max-width: 780px; margin: auto; background: white; padding: 24px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.08); }
  h1 { color: #0f172a; margin-top: 0; }
  .btn { display: inline-block; padding: 10px 16px; background: #1d4ed8; color: white; text-decoration: none; border-radius: 6px; font-weight: bold; margin-right: 8px; }
  .btn-green { background: #059669; }
  .btn-red { background: #dc2626; }
  pre { background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
  .badge { background: #dbeafe; color: #1e40af; padding: 4px 10px; border-radius: 99px; font-size: 13px; font-weight: bold; }
</style></head>
<body>
<div class="card">
  <h1>{{ title }}</h1>
  {% if not user %}
    <p>Trạng thái: <span style="color:#dc2626;font-weight:bold;">Chưa đăng nhập</span></p>
    <p>Luồng bảo mật: <b>HTTPS/TLS + OIDC Authorization Code + PKCE (S256) + RS256/JWKS</b>.</p>
    <a class="btn" href="/login">Đăng nhập qua SSO (IdP)</a>
  {% else %}
    <p>Xin chào: <span class="badge">{{ user.name }} ({{ user.sub }} - Lớp {{ user.class }})</span></p>
    <p>
      <a class="btn btn-green" href="{{ other_url }}" target="_blank">Mở {{ other_name }} (SSO)</a>
      <a class="btn btn-red" href="/logout">Đăng xuất SSO</a>
    </p>
    <h3>1. ID Token Claims (Xác minh chữ ký RS256 qua JWKS):</h3>
    <pre>{{ id_claims }}</pre>
    <h3>2. Dữ liệu từ API Gateway qua HTTPS:</h3>
    <pre>{{ api_data }}</pre>
  {% endif %}
</div>
</body></html>
"""

@app.route("/")
def index():
    user = session.get("user")
    api_data = None
    if user and "access_token" in session:
        try:
            r = requests.get(
                f"{API_GATEWAY_URL}/api/student-records",
                headers={"Authorization": f"Bearer {session['access_token']}"},
                verify=verify_arg(),
                timeout=3
            )
            api_data = r.text
        except Exception as e:
            api_data = f"Lỗi gọi API Gateway: {e}"
    return render_template_string(
        INDEX_HTML,
        title=APP_TITLE,
        user=user,
        id_claims=session.get("id_claims"),
        api_data=api_data,
        other_name=OTHER_APP_NAME,
        other_url=OTHER_APP_URL
    )

@app.route("/login")
def login():
    state = str(uuid.uuid4())
    nonce = str(uuid.uuid4())
    code_verifier, code_challenge = generate_pkce_pair()
    session["oauth_state"] = state
    session["oauth_nonce"] = nonce
    session["pkce_verifier"] = code_verifier
    auth_url = (
        f"{IDP_PUBLIC_URL}/authorize?response_type=code"
        f"&client_id={CLIENT_ID}&redirect_uri={REDIRECT_URI}"
        f"&scope=openid+profile&state={state}&nonce={nonce}"
        f"&code_challenge={code_challenge}&code_challenge_method=S256"
    )
    return redirect(auth_url)

@app.route("/callback")
def callback():
    code = request.args.get("code", "")
    state = request.args.get("state", "")
    if not code or state != session.get("oauth_state"):
        return "Lỗi xác thực state (Chống CSRF)", 400

    code_verifier = session.pop("pkce_verifier", "")
    resp = requests.post(f"{IDP_INTERNAL_URL}/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": code_verifier
    }, verify=verify_arg(), timeout=5)

    if resp.status_code != 200:
        return f"Lỗi đổi token từ IdP: {resp.text}", 400

    tokens = resp.json()
    id_token = tokens["id_token"]
    access_token = tokens["access_token"]

    try:
        claims = verify_id_token_with_jwks(id_token, session.get("oauth_nonce", ""))
    except Exception as e:
        return f"Xác minh ID Token thất bại: {str(e)}", 400

    session["user"] = claims
    session["id_claims"] = str(claims)
    session["access_token"] = access_token
    return redirect("/")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(f"{IDP_PUBLIC_URL}/logout?post_logout_redirect_uri=https://localhost:{PORT}/")
