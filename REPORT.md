# API Honeypot — Project Report

## 1. Abstract
This project creates an API honeypot to monitor and analyze attacker behavior safely. It logs requests, redacts sensitive info, and tracks honeytoken hits.

## 2. Motivation
APIs are a prime target for attacks (credential stuffing, token theft, SQL injection). Honeypots allow us to safely observe attacker methods.

## 3. Goals
- Deploy a local, isolated API honeypot
- Capture attacker requests and patterns
- Demonstrate honeytoken detection

## 4. Architecture
- Flask app (`app.py`)
- Docker container + Docker Compose
- Logging in JSON
- CSV analysis via `analyze.py`

## 5. Deployment Steps
1. Install Docker Desktop
2. Extract project folder
3. Run:
docker compose build
docker compose up -d

markdown
Copy code
4. Test API with `curl` or Postman

## 6. Findings
- Top endpoints attacked: `/login`, `/admin`
- Top source IPs (sanitized)
- Honeytoken hits recorded

## 7. Improvements & Future Work
- ELK integration for real-time visualization
- Machine learning analysis of payloads
- Cloud deployment for research

## 8. Safety & Ethics
- Logs sanitized
- Honeypot isolated
- Do not expose to public networks