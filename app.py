from flask import Flask, request, jsonify, render_template
import requests
import time
import random

app = Flask(__name__)

# --- PHASE 2: SYSTEM MEMORY ---
# Local keys authorized for internal microservices (FastAPI & Dummy endpoints)
authorized_local_keys = set(["college_demo_key"]) 
users_db = {"101": {"total_bill": 5000, "coupons_used": 0, "refunds_claimed": 0}}

# --- PHASE 3: THREAT INTELLIGENCE LOGS ---
api_logs = []
security_alerts = []
user_profiles = {}

# --- INTERNAL DESTINATIONS ---
FASTAPI_BACKEND_URL = "http://localhost:8000"
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"

# --- THE CORE DETECTION ENGINE ---
def inspect_and_log(target_system, ip, endpoint, payload, response_code, api_key="No_Key"):
    current_time = time.strftime("%H:%M:%S")
    user_id = str(payload.get("user_id", ip)) # Use IP as identifier if no user_id is provided

    # 1. Log the traffic
    api_logs.insert(0, {
        "timestamp": current_time, "target": target_system, "api_key": api_key, 
        "ip": ip, "endpoint": endpoint, "status": response_code, "payload": str(payload)
    })
    if len(api_logs) > 60: api_logs.pop()

    if user_id not in user_profiles:
        user_profiles[user_id] = {"request_times": [], "logins": 0, "coupons": 0, "refunds": 0}

    # 2. Universal Rate Limiting (Protects ALL targets, including OpenRouter)
    current_epoch = time.time()
    user_profiles[user_id]["request_times"].append(current_epoch)
    user_profiles[user_id]["request_times"] = [t for t in user_profiles[user_id]["request_times"] if current_epoch - t < 10]
    
    if len(user_profiles[user_id]["request_times"]) > 6:
        trigger_alert(user_id, ip, "Rate Limit Flood", f"Target: {target_system}. System preventing DoS.")
        return False # Block traffic

    # 3. Rule-Based Business Logic Checks (For Local APIs)
    if endpoint == "/api/login":
        user_profiles[user_id]["logins"] += 1
        if user_profiles[user_id]["logins"] > 4:
            trigger_alert(user_id, ip, "Brute Force", "Excessive login attempts.")

    if endpoint == "/api/apply-coupon" and response_code == 200:
        user_profiles[user_id]["coupons"] += 1
        if user_profiles[user_id]["coupons"] > 2:
            trigger_alert(user_id, ip, "Logic Abuse", "Coupon limit bypassed.")

    if endpoint == "/api/refund" and response_code == 200:
        user_profiles[user_id]["refunds"] += 1
        if user_profiles[user_id]["refunds"] > 1:
            trigger_alert(user_id, ip, "Refund Fraud", "Multiple refunds on single ID.")

    return True # Allow traffic

def trigger_alert(user_id, ip, attack_type, description):
    security_alerts.insert(0, {
        "timestamp": time.strftime("%H:%M:%S"), "user_id": user_id, 
        "ip": ip, "attack_type": attack_type, "description": description
    })
    if len(security_alerts) > 20: security_alerts.pop()
    
@app.route('/simulator')
def simulator():
    return render_template('simulator.html')

# --- FRONTEND ROUTE ---
@app.route('/')
def dashboard():
    return render_template('index.html')

@app.route('/api/dashboard-data', methods=['GET'])
def get_dashboard_data():
    return jsonify({"logs": api_logs, "alerts": security_alerts})

@app.route('/api/register-key', methods=['POST'])
def register_key():
    new_key = request.json.get("api_key")
    if new_key:
        authorized_local_keys.add(new_key)
        return jsonify({"msg": "Key Authorized for Local Microservices"}), 200
    return jsonify({"error": "Failed"}), 400


# ROUTING TARGET 1: THE REAL INTERNET (OpenRouter Proxy)

@app.route('/proxy/openrouter', methods=['POST'])
def proxy_to_openrouter():
    data = request.json
    api_key = data.get("api_key", request.headers.get("Authorization", "").replace("Bearer ", ""))
    client_ip = request.remote_addr

    if not api_key:
        inspect_and_log("OpenRouter", client_ip, "/proxy/openrouter", data, 403)
        trigger_alert(client_ip, client_ip, "Auth Missing", "Dropped: No external key provided.")
        return jsonify({"error": "Gateway Blocked: Missing Key"}), 403

    # Run the Gateway Security Engine BEFORE spending OpenRouter credits
    is_safe = inspect_and_log("OpenRouter", client_ip, "/proxy/openrouter", data, "PENDING", api_key[:10]+"...")
    
    if not is_safe:
        return jsonify({"error": "Gateway Blocked: Rate Limit or Threat Detected"}), 429

    # If safe, physically route to the internet
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {"model": "google/gemini-2.5-flash-pro", "messages": [{"role": "user", "content": data.get("prompt", "Hello")}]}

    try:
        response = requests.post(OPENROUTER_URL, headers=headers, json=payload)
        inspect_and_log("OpenRouter", client_ip, "/proxy/openrouter", data, response.status_code, api_key[:10]+"...")
        return jsonify(response.json()), response.status_code
    except requests.exceptions.RequestException:
        trigger_alert(client_ip, client_ip, "Routing Error", "Failed to reach external AI server.")
        return jsonify({"error": "Gateway Error: External Server Offline"}), 502


# ROUTING TARGET 2: INDEPENDENT LOCAL MICROSERVICE (FastAPI Proxy)

@app.route('/proxy/local/<path:subpath>', methods=['GET', 'POST'])
def proxy_to_fastapi(subpath):
    client_ip = request.remote_addr
    api_key = request.headers.get("X-API-Key", "No_Key")
    data = request.json if request.is_json else {}

    # Local microservices require pre-authorized keys
    if api_key not in authorized_local_keys:
        inspect_and_log("FastAPI", client_ip, f"/{subpath}", data, 403, api_key)
        trigger_alert(client_ip, client_ip, "Auth Bypass", f"Unauthorized attempt on FastAPI.")
        return jsonify({"error": "Gateway Blocked: Invalid Key"}), 403

    is_safe = inspect_and_log("FastAPI", client_ip, f"/{subpath}", data, "PENDING", api_key)
    if not is_safe:
        return jsonify({"error": "Gateway Blocked: Threat Detected"}), 429

    # Dynamically forward traffic to the FastAPI server running on Port 8000
    target_url = f"{FASTAPI_BACKEND_URL}/{subpath}"
    try:
        if request.method == 'GET':
            res = requests.get(target_url)
        else:
            res = requests.post(target_url, json=data)
            
        inspect_and_log("FastAPI", client_ip, f"/{subpath}", data, res.status_code, api_key)
        return jsonify(res.json()), res.status_code
    except requests.exceptions.ConnectionError:
        trigger_alert(client_ip, client_ip, "Routing Error", "FastAPI server is offline on port 8000.")
        return jsonify({"error": "Gateway Error: Internal Microservice Offline"}), 502


# ROUTING TARGET 3: INTERNAL VULNERABLE APIs (Dashboard Simulation)

@app.route('/api/<endpoint>', methods=['POST'])
def vulnerable_endpoints(endpoint):
    data = request.json
    api_key = request.headers.get("X-API-Key", "No_Key")
    user_id = str(data.get("user_id", "Unknown"))
    client_ip = request.remote_addr

    if api_key not in authorized_local_keys:
        inspect_and_log("VulnerableApp", client_ip, f"/api/{endpoint}", data, 403, api_key)
        trigger_alert(user_id, client_ip, "Auth Bypass", "Invalid key on local simulation.")
        return jsonify({"error": "Unauthorized"}), 403

    # Business Logic Processing
    if endpoint == "login":
        inspect_and_log("VulnerableApp", client_ip, "/api/login", data, 200, api_key)
        return jsonify({"msg": "Login OK"}), 200

    elif endpoint == "apply-coupon":
        if user_id in users_db and data.get("coupon") == "SAVE50":
            users_db[user_id]["total_bill"] -= 50
            inspect_and_log("VulnerableApp", client_ip, "/api/apply-coupon", data, 200, api_key)
            return jsonify({"msg": "Coupon Applied"}), 200
        inspect_and_log("VulnerableApp", client_ip, "/api/apply-coupon", data, 400, api_key)
        return jsonify({"error": "Failed"}), 400

    elif endpoint == "refund":
        if user_id in users_db:
            inspect_and_log("VulnerableApp", client_ip, "/api/refund", data, 200, api_key)
            return jsonify({"msg": "Refund Processed"}), 200
        inspect_and_log("VulnerableApp", client_ip, "/api/refund", data, 400, api_key)
        return jsonify({"error": "Failed"}), 400

    return jsonify({"error": "Endpoint not found"}), 404

if __name__ == '__main__':
    app.run(port=5000, debug=True)