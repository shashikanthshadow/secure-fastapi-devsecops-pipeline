# Secure FastAPI DevSecOps CI/CD Pipeline

A portfolio-ready **Application Security & DevSecOps** project demonstrating automated security testing for a **Python FastAPI** REST API using **GitHub Actions**.

The repository includes two side-by-side variants:
- **`vulnerable/`** — Intentionally flawed endpoints (educational demo only) to prove scanners detect real issues.
- **`secure/`** — Remediated production-style patterns that pass the enforced SAST gate.

---

## Pipeline Architecture

```mermaid
flowchart LR
    A[Git Push / PR] --> B[Gitleaks<br/>Secrets Scan]
    A --> C[Semgrep<br/>SAST Code Scan]
    A --> D[Trivy<br/>SCA + Docker CVE Scan]
    D --> E[FastAPI Container<br/>/openapi.json]
    E --> F[OWASP ZAP<br/>DAST API Scan]
```

| Stage | Tool | What It Checks |
|---|---|---|
| **Secrets** | **Gitleaks** | Hardcoded API keys, tokens, credentials in code and git history |
| **SAST** | **Semgrep** | Insecure Python/FastAPI patterns (SQLi, path traversal, CORS, etc.) |
| **SCA & Container** | **Trivy** | Vulnerable dependencies (`requirements.txt`) & Docker base image CVEs |
| **DAST (API)** | **OWASP ZAP API Scan** | Dynamic checks driven directly by FastAPI's auto-generated `/openapi.json` |

---

## Findings → Remediation Summary

| # | Vulnerability | Where It Appears (`vulnerable/main.py`) | Detected By | Remediation (`secure/main.py`) |
|---|---|---|---|---|
| 1 | **Overly Permissive CORS** | `allow_origins=["*"]` with `allow_credentials=True` | Semgrep / Review | Explicit `ALLOWED_ORIGINS` allowlist loaded from environment |
| 2 | **Hardcoded Secret** | `INTERNAL_API_KEY = "demo-hardcoded..."` | Gitleaks / Semgrep | Secrets loaded from environment variables (`os.getenv`) |
| 3 | **SQL Injection** | f-string query in `/notes/search` | Semgrep | Parameterized SQL query (`?` placeholders) scoped to `current_user` |
| 4 | **IDOR / BOLA** | `/notes/{note_id}` returns any user's note without auth | Manual / API Auth Test | Bearer auth dependency + strict ownership check (`403 Forbidden`) |
| 5 | **Path Traversal** | `os.path.join(FILES_DIR, name)` without containment | Semgrep / Review | `Path(name).name` + `.resolve()` + `is_relative_to(FILES_DIR)` |

Additional container hardening in `Dockerfile`: runs as non-root user (`appuser`) on `python:3.12-slim`.

---

## Running Locally

```bash
# Install dependencies
pip install -r requirements.txt

# Run the secure API (set demo tokens via env vars)
export DEMO_ALICE_TOKEN="alice-local-demo-token"
export DEMO_BOB_TOKEN="bob-local-demo-token"
uvicorn secure.main:app --reload --port 8000
```

Interactive OpenAPI docs are automatically available at:
- Swagger UI: `http://localhost:8000/docs`
- OpenAPI JSON: `http://localhost:8000/openapi.json`

### Running with Docker

```bash
docker build --build-arg APP_VARIANT=secure -t secure-fastapi-demo .
docker run -p 8000:8000 -e DEMO_ALICE_TOKEN=alice-token secure-fastapi-demo
```

---

## 30-Second Interview Summary

> *"I built a FastAPI DevSecOps pipeline in GitHub Actions with side-by-side vulnerable and remediated API variants. Every push runs Gitleaks for secrets, Semgrep for SAST with an enforced gate on `secure/`, Trivy for dependency and container CVEs, and OWASP ZAP API Scan directly against FastAPI's `/openapi.json`. It demonstrates shift-left detection and concrete code-level fixes for SQLi, IDOR/BOLA, Path Traversal, weak CORS, and hardcoded secrets."*

---

*Educational demo only. Do not deploy `vulnerable/` to any public network.*
