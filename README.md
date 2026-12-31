# Secure FastAPI DevSecOps CI/CD Pipeline

[![DevSecOps Security Pipeline](https://github.com/shashikanthshadow/secure-fastapi-devsecops-pipeline/actions/workflows/security.yml/badge.svg)](https://github.com/shashikanthshadow/secure-fastapi-devsecops-pipeline/actions/workflows/security.yml)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Non--Root-2496ED?logo=docker&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-API%20Top%2010-000000?logo=owasp&logoColor=white)

An end-to-end **Application Security & DevSecOps** reference implementation demonstrating automated shift-left security testing for a **Python FastAPI** REST API using **GitHub Actions**.

This repository ships two side-by-side variants:
- **`vulnerable/`** — Intentionally flawed endpoints (educational demo only) used to validate that security tooling detects real weaknesses.
- **`secure/`** — Remediated implementation with defensive coding patterns that pass the enforced CI/CD SAST gate.

---

## Architecture

```mermaid
flowchart LR
    A[Push / Pull Request] --> B[Gitleaks<br/>Secrets Scan]
    A --> C[Semgrep<br/>SAST Code Scan]
    A --> D[Trivy<br/>SCA + Container CVE]
    A --> E[FastAPI Container<br/>/openapi.json]
    E --> F[OWASP ZAP<br/>DAST API Scan]
```

### Security Stages & Gate Policy

| Stage | Tool | Scope | Policy | Rationale |
|---|---|---|---|---|
| **Secrets** | **Gitleaks** | Repository & Git commit history | Audit (`continue-on-error: true`) | Flags accidental hardcoded credentials without exposing secrets in logs. |
| **SAST** | **Semgrep** (`p/python`, `p/fastapi`) | `vulnerable/` & `secure/` | Audit on `vulnerable/`, **Blocking gate (`--error`) on `secure/`** | High-confidence code checks block regressions before merge. |
| **SCA & Container** | **Trivy** (`aquasec/trivy:latest`) | `requirements.txt` & Docker image | Audit (`--exit-code 0`, `HIGH`/`CRITICAL`) | Tracks dependency and base-image CVEs without blocking on unpatched upstream packages. |
| **DAST (API)** | **OWASP ZAP API Scan** | Live container via `/openapi.json` | Audit (`continue-on-error: true`) | Tests live HTTP behavior, headers, and API routes dynamically without relying on HTML crawling. |

---

## Security Findings & Remediation Matrix

| # | Vulnerability | OWASP / CWE | Vulnerable Pattern (`vulnerable/main.py`) | Remediation (`secure/main.py`) | Detection |
|---|---|---|---|---|---|
| 1 | **Overly Permissive CORS** | A05:2021 / CWE-942 | `allow_origins=["*"]` with `allow_credentials=True` | Explicit `ALLOWED_ORIGINS` allowlist via environment variable | Semgrep / Review |
| 2 | **Hardcoded Secret** | A07:2021 / CWE-798 | `INTERNAL_API_KEY = "demo-hardcoded..."` | Secrets loaded from environment variables (`os.getenv`) | Gitleaks / Semgrep |
| 3 | **SQL Injection** | A03:2021 / CWE-89 | f-string interpolation in `/notes/search` | Parameterized SQL query (`?` placeholders) scoped to `current_user` | Semgrep |
| 4 | **IDOR / BOLA** | API1:2023 / CWE-639 | `/notes/{note_id}` serves any note with no auth | Bearer auth dependency + strict ownership check (`403 Forbidden`) | Manual / Auth Test |
| 5 | **Path Traversal** | A01:2021 / CWE-22 | `os.path.join(FILES_DIR, name)` with no containment | `Path(name).name` + `.resolve()` + `is_relative_to(FILES_DIR)` | Semgrep / Review |

### Container & Pipeline Hardening
- **Minimal Base Image:** `python:3.12-slim` reduces OS package attack surface.
- **Non-Root Execution:** Container creates and runs as dedicated user `appuser`.
- **Least-Privilege CI Token:** Workflow declares `permissions: contents: read, security-events: write`.
- **Parameterized Builds:** Supports `--build-arg APP_VARIANT=secure|vulnerable`.

---

## Repository Structure

```text
secure-fastapi-devsecops-pipeline/
├── .github/
│   └── workflows/
│       └── security.yml      # Gitleaks, Semgrep, Trivy, OWASP ZAP API Scan
├── secure/
│   └── main.py               # Remediated FastAPI service
├── vulnerable/
│   └── main.py               # Intentionally vulnerable demo API
├── Dockerfile                # Hardened non-root multi-variant image
├── requirements.txt          # Pinned Python dependencies
├── .gitignore
└── README.md
```

---

## Running Locally

### Python (Virtual Environment)

```bash
pip install -r requirements.txt

# Linux / macOS
export DEMO_ALICE_TOKEN="alice-local-demo-token"
export DEMO_BOB_TOKEN="bob-local-demo-token"
uvicorn secure.main:app --reload --port 8000
```

```powershell
# Windows PowerShell
$env:DEMO_ALICE_TOKEN="alice-local-demo-token"
$env:DEMO_BOB_TOKEN="bob-local-demo-token"
uvicorn secure.main:app --reload --port 8000
```

Auto-generated OpenAPI endpoints:
- Swagger UI: `http://localhost:8000/docs`
- OpenAPI Spec: `http://localhost:8000/openapi.json`

### Docker

```bash
docker build --build-arg APP_VARIANT=secure -t secure-fastapi-demo .
docker run -p 8000:8000 -e DEMO_ALICE_TOKEN=alice-token secure-fastapi-demo
```

---

## Disclaimer

The `vulnerable/` module exists strictly for authorized security education and scanner validation. Do not deploy it to production or public networks.
