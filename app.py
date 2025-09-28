# app.py
from flask import Flask, request, jsonify
import json, datetime, hashlib, os

LOGFILE = os.getenv("HONEYPOT_LOG", "/data/honeypot.log")
HONEYTOKENS = os.getenv("HONEYTOKENS", "fake_api_key_1,fake_api_key_2").split(",")

app = Flask(__name__)

def mask_secret(value):
    if value is None:
        return None
    h = hashlib.sha256(value.encode('utf-8')).hexdigest()
    return h[:16]

def redact_request(req_json, headers):
    safe_json = {}
    try:
        for k,v in (req_json or {}).items():
            if isinstance(v, str) and any(s in k.lower() for s in ["pass","token","secret","api_key","cvv","card"]):
                safe_json[k] = "<REDACTED_HASH:%s>" % mask_secret(v)
            else:
                safe_json[k] = v
    except Exception:
        safe_json = {"_raw": str(req_json)}
    safe_headers = {}
    for k,v in headers.items():
        lk = k.lower()
        if lk == "authorization" or "cookie" in lk:
            safe_headers[k] = "<REDACTED_HASH:%s>" % mask_secret(str(v))
        else:
            safe_headers[k] = v
    return safe_json, safe_headers

def log_event(evt):
    evt["ts"] = datetime.datetime.utcnow().isoformat() + "Z"
    os.makedirs(os.path.dirname(LOGFILE), exist_ok=True)
    with open(LOGFILE, "a") as f:
        f.write(json.dumps(evt) + "\n")

def check_honeytoken(headers, body):
    tokens = []
    auth = headers.get("Authorization") or headers.get("authorization")
    if auth:
        tokens.append(auth.split()[-1])
    for k in (body or {}).keys():
        if "token" in k.lower() or "key" in k.lower() or "api" in k.lower():
            v = body.get(k)
            if isinstance(v, str):
                tokens.append(v)
    for t in tokens:
        if t in HONEYTOKENS:
            return True, t
    return False, None

@app.route("/", methods=["GET"])
def index():
    payload = {"status":"ok","service":"payment-api","version":"1.0"}
    safe_body, safe_headers = redact_request(None, dict(request.headers))
    evt = {"src_ip": request.remote_addr, "method": "GET","path":"/","headers": safe_headers, "body": safe_body}
    log_event(evt)
    return jsonify(payload)

@app.route("/login", methods=["POST"])
def login():
    body = request.get_json(silent=True) or {}
    safe_body, safe_headers = redact_request(body, dict(request.headers))
    evt = {"src_ip": request.remote_addr, "method":"POST","path":"/login","headers": safe_headers, "body": safe_body}
    is_honey, token = check_honeytoken(dict(request.headers), body)
    if is_honey:
        evt["honeytoken_hit"] = token
    log_event(evt)
    return jsonify({"status":"error","message":"invalid username or password"}), 401

@app.route("/payments", methods=["POST"])
def payments():
    body = request.get_json(silent=True) or {}
    safe_body, safe_headers = redact_request(body, dict(request.headers))
    evt = {"src_ip": request.remote_addr, "method":"POST", "path":"/payments","headers": safe_headers, "body": safe_body}
    is_honey, token = check_honeytoken(dict(request.headers), body)
    if is_honey:
        evt["honeytoken_hit"] = token
    log_event(evt)
    return jsonify({"status":"error","message":"payment failed"}), 400

@app.route("/admin", methods=["GET","POST"])
def admin():
    body = request.get_json(silent=True) or {}
    safe_body, safe_headers = redact_request(body, dict(request.headers))
    evt = {"src_ip": request.remote_addr, "method": request.method, "path":"/admin", "headers": safe_headers, "body": safe_body}
    log_event(evt)
    return jsonify({"status":"forbidden","message":"admin access required"}), 403

if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOGFILE), exist_ok=True)
    app.run(host="0.0.0.0", port=int(os.getenv("PORT","8080")))
