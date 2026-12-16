import os
import jwt
import requests
from flask import Flask, request, jsonify

app = Flask(__name__)
ISSUER = os.getenv("ISSUER", "https://localhost:8000")
JWKS_URL = os.getenv("JWKS_URL", "https://idp:8000/.well-known/jwks.json")
CA_BUNDLE_PATH = os.getenv("CA_BUNDLE_PATH", "/app/certs/ca.crt")

def verify_arg() -> str | bool:
    return CA_BUNDLE_PATH if CA_BUNDLE_PATH and os.path.exists(CA_BUNDLE_PATH) else True

def get_jwks_client():
 sess = requests.Session()
 sess.verify = verify_arg()
 JWKS_CLIENT = jwt.PyJWKClient(JWKS_URL, session=sess)

RECORDS = {
    "66132885": {
        "mssv": "66132885",
        "ho_ten": "Phạm Đinh Bảo Phúc",
        "lop": "66TTMTT",
        "hoc_phan": [
            {"ma_hp": "IT001", "ten_hp": "Hệ thống phân tán & An toàn mạng", "diem": 9.0},
            {"ma_hp": "IT002", "ten_hp": "Quản trị mạng Linux", "diem": 8.8}
        ]
    }
}

@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp

@app.route("/api/student-records")
def get_records():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Thiếu Bearer Access Token"}), 401

    token = auth_header.split(" ", 1)[1].strip()
    try:
        signing_key = get_jwks_client().get_signing_key_from_jwt(token)
        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            issuer=ISSUER,
            audience="ntu-resource-api"
        )
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "Access Token đã hết hạn"}), 401
    except jwt.InvalidTokenError as e:
        return jsonify({"error": f"Token không hợp lệ: {str(e)}"}), 401

    jti = payload.get("jti")
    if jti:
        try:
            r = requests.get(f"https://idp:8000/is-revoked/{jti}", verify=verify_arg(), timeout=2)
            if r.status_code == 200 and r.json().get("revoked"):
                return jsonify({"error": "Access Token đã bị thu hồi"}), 401
        except Exception:
            pass

    scopes = payload.get("scope", "").split()
    if "grades:read" not in scopes:
        return jsonify({"error": "Không đủ quyền (thiếu scope grades:read)"}), 403

    sub = payload.get("sub")
    data = RECORDS.get(sub, {"message": "Không có dữ liệu"})
    return jsonify({
        "verified_by": "HTTPS + PKCE + RS256 API Gateway",
        "subject": sub,
        "jti": jti,
        "granted_scopes": scopes,
        "data": data
    })
