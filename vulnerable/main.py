"""
INTENTIONALLY VULNERABLE FastAPI Demo (Educational DevSecOps Pipeline Target Only)
Demonstrates common OWASP API & Web flaws so SAST/DAST/Secret scanners can catch them.
"""
import os
import sqlite3
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

app = FastAPI(title="Demo Notes API (Vulnerable)", version="1.0.0")

# FLAW 1: Overly permissive CORS with credentials
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# FLAW 2: Hardcoded secret / API key placeholder (detected by Gitleaks / Semgrep)
INTERNAL_API_KEY = "demo-hardcoded-api-key-do-not-use-in-prod"
FILES_DIR = "/tmp/demo_files"
DB_PATH = "/tmp/demo_vuln.db"


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, content TEXT)")
    conn.execute("INSERT OR IGNORE INTO notes VALUES (1, 'alice', 'Alice private note')")
    conn.execute("INSERT OR IGNORE INTO notes VALUES (2, 'bob', 'Bob private note')")
    conn.commit()
    conn.close()


init_db()


@app.get("/health")
def health():
    return {"status": "ok", "variant": "vulnerable"}


# FLAW 3: SQL Injection via string formatting (detected by Semgrep SAST)
@app.get("/notes/search")
def search_notes(q: str):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    query = f"SELECT id, owner, content FROM notes WHERE content LIKE '%{q}%'"
    rows = cursor.execute(query).fetchall()
    conn.close()
    return {"results": [{"id": r[0], "owner": r[1], "content": r[2]} for r in rows]}


# FLAW 4: Missing authorization / IDOR (any caller can read any user's note)
@app.get("/notes/{note_id}")
def get_note(note_id: int):
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT id, owner, content FROM notes WHERE id = ?", (note_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Note not found")
    return {"id": row[0], "owner": row[1], "content": row[2]}


# FLAW 5: Path Traversal (raw filename joined without canonicalization/containment check)
@app.get("/files", response_class=PlainTextResponse)
def read_file(name: str):
    target = os.path.join(FILES_DIR, name)
    if not os.path.exists(target):
        raise HTTPException(status_code=404, detail="File not found")
    with open(target, "r", encoding="utf-8", errors="replace") as f:
        return f.read()
