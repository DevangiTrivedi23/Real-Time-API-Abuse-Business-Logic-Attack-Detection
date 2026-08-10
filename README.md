# Real-Time API Abuse & Business Logic Attack Detection

A lightweight, Python-based inline API security gateway and threat detection system built with **Flask** and **FastAPI**. This application monitors incoming HTTP traffic in real time, enforces API authentication, mitigates Rate-Limit Flooding, and detects business logic exploits such as coupon stacking, refund fraud, and credential brute forcing.

---

## Project Overview

Modern web applications and microservices rely heavily on APIs to handle core business transactions. However, standard web application firewalls (WAFs) often fail to detect business logic attacks—malicious actions that use valid HTTP syntax while exploiting flawed application workflow rules.

This project implements an inline **API Security Gateway** that acts as a protective middleware in front of internal backend endpoints and external services. It continuously logs traffic metadata, tracks client request velocity over sliding time windows, enforces rate-limiting defenses against excessive request activity, and logs real-time security alerts when suspicious attack patterns are detected.

---

## Problem Being Addressed

1. **Business Logic Abuse**: Attackers exploiting application workflows (e.g., repeatedly applying discount codes or claiming multiple refunds on a single account).
2. **Rate-Limit Flooding**: High-frequency automated requests attempting to degrade service performance or exhaust external API credits.
3. **Credential Brute Forcing**: Rapid authentication attempts targeting login endpoints to compromise user accounts.
4. **Unauthorized API Access**: Unauthenticated requests attempting to access backend microservices without valid API keys.

---

## Key Features

- **Inline Traffic Inspection & Logging**: Automatically captures and records request metadata including timestamp, target service, client IP, endpoint URL, HTTP status code, API key, and payload contents.
- **Universal Rate-Limiting Engine**: Implements a sliding-window rate limiter (blocking requests when a single IP/User ID exceeds 6 requests within 10 seconds) with HTTP `429 Too Many Requests` status codes.
- **Rule-Based Business Logic Threat Detection**:
  - **Brute Force Detection**: Flags excessive login attempts (`/api/login`) when exceeding 4 attempts.
  - **Coupon Abuse Detection**: Flags illegal multiple redemptions on coupon endpoints (`/api/apply-coupon`) after 2 successful applications.
  - **Refund Fraud Detection**: Flags duplicate refund claims (`/api/refund`) after 1 successful refund.
  - **Authentication Enforcement**: Validates incoming `X-API-Key` headers against an authorized key registry (`authorized_local_keys`).
- **Multi-Target Proxy Routing System**:
  - **External API Proxy (`/proxy/openrouter`)**: Protects external AI APIs (OpenRouter) with gateway auth enforcement and rate limiting.
  - **Local Microservice Proxy (`/proxy/local/<subpath>`)**: Forwards authenticated requests dynamically to an independent FastAPI backend service running on port 8000.
  - **Stateful Vulnerable API Simulation (`/api/<endpoint>`)**: Simulates e-commerce transactions and state changes.
- **Real-Time Security Dashboard (`index.html`)**: Dark-mode web interface displaying live request counters, alert totals, blocked request statistics, active users, traffic logs, and security alert events via 1-second interval polling.
- **Interactive E-Commerce Attack Simulator (`simulator.html`)**: Interactive testing interface displaying simulated customer account metrics (balance, logins, coupons, refunds) alongside action controls for testing normal behavior and triggering simulated attacks.

---

## Technologies Used

- Python 3
- Flask
- FastAPI
- Uvicorn
- Requests
- HTML5
- Vanilla JavaScript
- Fetch API
- CSS3

---

## Project Structure

```text
DEVANGI/
├── templates/
│   ├── index.html
│   └── simulator.html
├── .gitignore
├── app.py
├── fastapi_backend.py
├── README.md
└── requirements.txt
```

---

## Installation & Setup

### Prerequisites
- **Python 3.8+** installed on your system.

### 1. Clone the Repository
```bash
git clone https://github.com/your-username/your-repo-name.git
cd your-repo-name
```

### 2. Set Up a Virtual Environment (Optional but Recommended)

**On Windows:**
```powershell
python -m venv venv
venv\Scripts\activate
```

**On Linux / macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

---

## Running the Application

### 1. Run the Main Flask Security Gateway & Dashboard
```bash
python app.py
```
The Flask application starts on `http://127.0.0.1:5000`.

- **Real-Time Dashboard**: Navigate to `http://127.0.0.1:5000/`
- **Attack Simulator**: Navigate to `http://127.0.0.1:5000/simulator`

### 2. Run the FastAPI Microservice Backend (Optional)
To test microservice proxying through `/proxy/local/<subpath>`, run the independent FastAPI backend on port 8000.

*(Note: Uncomment the FastAPI route definitions inside `fastapi_backend.py` before running).*

```bash
python fastapi_backend.py
```
*Alternatively, run with Uvicorn:*
```bash
uvicorn fastapi_backend:app --host 127.0.0.1 --port 8000
```

---

## How to Use the Application

1. Launch `app.py` in your terminal.
2. Open `http://127.0.0.1:5000/` in your browser to view the **Real-Time Security Dashboard**.
3. Open `http://127.0.0.1:5000/simulator` in another browser tab to access the **Attack Simulator**.
4. Perform **Legitimate Actions** (Normal Login, Apply Coupon `SAVE50`, Request Refund) and verify normal processing.
5. Click **Attack Buttons** in the simulator (Brute Force Flood, Coupon Abuse, Refund Fraud, predefined test scenarios).
6. Switch back to the **Security Dashboard** to watch live traffic entries, rate-limiting blocks (`HTTP 429`), authorization blocks (`HTTP 403`), and real-time security alerts.

---

## Implemented Security & Attack Detection Functionality

| Threat / Attack Type | Target Endpoint | Detection Logic | Gateway Defense Action |
| :--- | :--- | :--- | :--- |
| **Rate-Limit Flooding** | All Endpoints | >6 requests within 10 seconds per IP/User ID | Blocks request with `HTTP 429` & logs "Rate Limit Flood" alert |
| **Credential Brute Force** | `/api/login` | >4 login attempts tracked per user profile | Triggers "Brute Force" alert on dashboard |
| **Coupon Abuse** | `/api/apply-coupon` | >2 successful coupon redemptions (`SAVE50`) | Triggers "Logic Abuse" alert on dashboard |
| **Refund Fraud** | `/api/refund` | >1 successful refund processed for user | Triggers "Refund Fraud" alert on dashboard |
| **Unauthorized Access** | Microservice / Proxy | Invalid or missing `X-API-Key` | Blocks request with `HTTP 403` & logs "Auth Bypass" alert |

---

## Screenshots

> *Replace the image paths below with actual screenshots of your running application before uploading to GitHub.*

| Real-Time Security Dashboard | E-Commerce Attack Simulator |
| :---: | :---: |
| ![Security Dashboard](docs/screenshots/dashboard.png) | ![Attack Simulator](docs/screenshots/simulator.png) |

---

## Security Note

This project is intended for local security testing and educational purposes.

Do not commit real API keys, passwords, authentication tokens, or other sensitive credentials to the repository. Use environment variables or local configuration files for sensitive information.

---

## Future Improvements

- **Database Persistence**: Integrate SQLite or PostgreSQL to persist traffic logs and user profiles across server restarts.
- **Pattern Matching Rules**: Add regex payload scanning for common SQL Injection (`SQLi`) and Cross-Site Scripting (`XSS`) signature detection.
- **WebSocket Streaming**: Replace 1-second interval HTTP polling with WebSockets for real-time push alerts.
- **JWT & Role-Based Access Control**: Implement JSON Web Token authentication for fine-grained client authorization.

---

## Author

- **Cybersecurity Student Portfolio Project**
- GitHub: [@your-username](https://github.com/your-username)
- LinkedIn: [Your Profile](https://linkedin.com/in/your-profile)
