# API Honeypot Project

**Short description:**  
This is a sandboxed API honeypot that mimics common REST endpoints (`/`, `/login`, `/payments`, `/admin`). It logs attacker requests (headers, JSON payloads) with sensitive data redacted and tracks honeytoken hits for alerts.

## Features
- Flask-based fake API (Dockerized)
- Redacts sensitive data like passwords and tokens
- Honeytoken support to detect fake API keys
- Local logging to `data/honeypot.log` and CSV analysis (`analyze.py`)
- Safe: isolated container with optional egress-block rules

## Files
- `app.py` — Flask honeypot
- `Dockerfile`, `docker-compose.yml` — for deployment
- `analyze.py` — generate CSV summaries
- `docs/report.md` — project report template
- `data/honeypot_sanitized.csv` — sanitized sample data
- `scripts/` — optional helper scripts

## Setup (Windows)
1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop)
2. Extract the project folder
3. Open the folder in Explorer
4. Build & run the container:
-docker compose build
-docker compose up -d

5. Test with:
curl -X POST http://localhost:8080/login -H "Content-Type: application/json" -d '{"username":"admin","password":"123456"}'

6.View logs:
docker logs -f api_honeypot

## Safety & Ethics
- Run only in a controlled environment
- Do not expose the honeypot to the internet
- Never commit raw logs or secrets

## License
MIT