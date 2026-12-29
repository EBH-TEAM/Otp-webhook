import json
import os
import time
import threading
from flask import Flask, request, jsonify
import requests

app = Flask(__name__)

DATABASE_URL = os.environ.get(
    "FIREBASE_DB_URL",
    "https://my-otp-bot-1-default-rtdb.firebaseio.com"
).rstrip("/")

# অপশন ১: Firebase Console -> Project settings -> Service accounts -> Database secrets (অথবা Legacy token)
FIREBASE_DB_SECRET = os.environ.get("FIREBASE_DB_SECRET", "").strip()

# অপশন ২: Service Account JSON (পুরো JSON এক লাইনে অথবা base64 না দিয়ে সরাসরি string হিসেবে)
FIREBASE_SERVICE_ACCOUNT_JSON = os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()

# অপশন ৩: ওয়েবহুক সুরক্ষার জন্য (ঐচ্ছিক)
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "").strip()

write_lock = threading.Lock()
_cached_token = {"token": None, "exp": 0}


def get_service_account_access_token():
    """Service Account JSON থাকলে OAuth2 access token নেয় (google-auth ছাড়াই কাজ করার মতো রাখতে চাইলে pyjwt/cryptography লাগবে; তাই সহজতর জন্য নিচে REST fallback রাখা হয়েছে)।"""
    if not FIREBASE_SERVICE_ACCOUNT_JSON:
        return None
    try:
        info = json.loads(FIREBASE_SERVICE_ACCOUNT_JSON)
    except Exception:
        return None

    # JWT তৈরি করতে cryptography লাগতে পারে; না থাকলে None ফেরত দেবে
    try:
        import base64
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        now = int(time.time())
        if _cached_token["token"] and now < _cached_token["exp"] - 60:
            return _cached_token["token"]

        def b64url(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode("utf-8")

        header = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
        payload = b64url(json.dumps({
            "iss": info["client_email"],
            "scope": "https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email",
            "aud": "https://oauth2.googleapis.com/token",
            "iat": now,
            "exp": now + 3600,
        }).encode())

        signing_input = f"{header}.{payload}".encode()
        private_key = serialization.load_pem_private_key(
            info["private_key"].encode("utf-8"),
            password=None,
        )
        signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        jwt_token = f"{header}.{payload}.{b64url(signature)}"

        resp = requests.post(
            "https://oauth2.googleapis.com/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": jwt_token,
            },
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        _cached_token["token"] = data["access_token"]
        _cached_token["exp"] = now + int(data.get("expires_in", 3600))
        return _cached_token["token"]
    except Exception:
        return None


def firebase_request(method: str, path: str, payload=None):
    clean_path = path.strip("/")
    url = f"{DATABASE_URL}/{clean_path}.json"
    params = {}

    headers = {"Content-Type": "application/json"}
    token = get_service_account_access_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    elif FIREBASE_DB_SECRET:
        params["auth"] = FIREBASE_DB_SECRET

    resp = requests.request(
        method=method.upper(),
        url=url,
        params=params,
        headers=headers,
        json=payload,
        timeout=15,
    )
    resp.raise_for_status()
    return resp.json() if resp.text else None


def extract_incoming_data(req):
    data = req.get_json(silent=True)
    if isinstance(data, dict) and data:
        return data
    if req.form:
        return dict(req.form)
    if req.args:
        return dict(req.args)
    return {}


@app.route("/", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "service": "otp-webhook-render",
        "database_url": DATABASE_URL,
        "auth_mode": (
            "service_account" if FIREBASE_SERVICE_ACCOUNT_JSON
            else ("db_secret" if FIREBASE_DB_SECRET else "open_rules_or_unauth")
        ),
    }), 200


@app.route("/webhook", methods=["POST", "GET"])
@app.route("/webhook/<provider>", methods=["POST", "GET"])
def webhook(provider="default"):
    if WEBHOOK_SECRET:
        provided = (
            request.headers.get("X-Webhook-Secret", "")
            or request.args.get("secret", "")
        )
        if provided != WEBHOOK_SECRET:
            return jsonify({"ok": False, "error": "unauthorized"}), 401

    raw = extract_incoming_data(request)

    user_id = str(
        raw.get("user_id")
        or raw.get("telegram_id")
        or raw.get("chat_id")
        or raw.get("uid")
        or ""
    ).strip()

    otp = str(
        raw.get("otp")
        or raw.get("code")
        or raw.get("message")
        or ""
    ).strip()

    # ব্যালেন্স পরিবর্তন বা নতুন ব্যালেন্স (যেটা আসে)
    amount_delta = raw.get("amount", raw.get("delta", raw.get("credit", 0)))
    new_balance_explicit = raw.get("balance")

    try:
        amount_delta = float(amount_delta or 0)
    except (TypeError, ValueError):
        amount_delta = 0.0

    if not user_id:
        return jsonify({"ok": False, "error": "user_id missing"}), 400

    now_ts = int(time.time())

    with write_lock:
        # ১. বর্তমান ব্যালেন্স আনা
        current_bal = 0.0
        try:
            existing_bal = firebase_request("GET", f"users/{user_id}/balance")
            if isinstance(existing_bal, (int, float)):
                current_bal = float(existing_bal)
        except Exception:
            current_bal = 0.0

        if new_balance_explicit is not None and str(new_balance_explicit) != "":
            try:
                updated_balance = float(new_balance_explicit)
            except (TypeError, ValueError):
                updated_balance = current_bal + amount_delta
        else:
            updated_balance = current_bal + amount_delta

        # ২. ব্যালেন্স আপডেট
        firebase_request("PUT", f"users/{user_id}/balance", updated_balance)
        firebase_request("PUT", f"users/{user_id}/updated_at", now_ts)

        # ৩. মেইন বটের জন্য OTP Queue-এ পুশ (বট এখান থেকে পড়ে পাঠাবে)
        queue_item = {
            "user_id": user_id,
            "provider": provider,
            "otp": otp,
            "amount_delta": amount_delta,
            "balance_after": updated_balance,
            "raw": raw,
            "status": "pending",
            "created_at": now_ts,
        }
        pushed = firebase_request("POST", "otp_queue", queue_item)
        queue_id = pushed.get("name") if isinstance(pushed, dict) else None

        # ৪. হিস্টোরি লগ
        firebase_request("POST", f"users/{user_id}/otp_history", {
            "queue_id": queue_id,
            "provider": provider,
            "otp": otp,
            "balance_after": updated_balance,
            "created_at": now_ts,
        })

    return jsonify({
        "ok": True,
        "queue_id": queue_id,
        "user_id": user_id,
        "balance": updated_balance,
    }), 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
