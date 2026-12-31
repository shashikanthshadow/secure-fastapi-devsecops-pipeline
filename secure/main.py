"""
REMEDIATED / SECURE FastAPI Demo
Fixes all 5 flaws from vulnerable/main.py:
  1. Strict CORS allowlist (no wildcard with credentials)
  2. Secrets loaded from environment variables (no hardcoded keys)
  3. Parameterized SQL queries (prevents SQL Injection)
  4. Authentication + ownership authorization check (prevents IDOR / BOLA)
  5. Canonical path resolution + base-directory containment check (prevents Path Traversal)
"""
import os
import sqlite3
from pathlib import Path
from typing import Optional
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

app = FastAPI(title="Demo Notes API (Secure)", version="1.0.0")

# FIX 1: Explicit CORS origin allowlist from environment
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "https://app.example.com").split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET"],
    allow_headers=["Authorization", "Content-Type"],
)

# FIX 2: Load secrets from environment variables (never hardcoded)
ALICE_TOKEN = os.getenv("DEMO_ALICE_TOKEN", "")
BOB_TOKEN = os.getenv("DEMO_BOB_TOKEN", "")
FILES_DIR = Path(os.getenv("FILES_DIR", "/tmp/demo_files")).resolve()
DB_PATH = os.getenv("DB_PATH", "/tmp/demo_secure.db")


def init_db():
    FILES_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, content TEXT)")
    conn.execute("INSERT OR IGNORE INTO notes VALUES (1, 'alice', 'Alice private note')")
    conn.execute("INSERT OR IGNORE INTO notes VALUES (2, 'bob', 'Bob private note')")
    conn.commit()
    conn.close()


init_db()


def get_current_user(authorization: Optional[str] = Header(default=None)) -> str:
    """Simple bearer-token demo dependency mapping token -> user."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = authorization.removeprefix("Bearer ").strip()
    if ALICE_TOKEN and token == ALICE_TOKEN:
        return "alice"
    if BOB_TOKEN and token == BOB_TOKEN:
        return "bob"
    raise HTTPException(status_code=401, detail="Invalid token")


@app.get("/health")
def health():
    return {"status": "ok", "variant": "secure"}


# FIX 3: Parameterized SQL query + scoped to authenticated user
@app.get("/notes/search")
def search_notes(q: str, current_user: str = Depends(get_current_user)):
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT id, owner, content FROM notes WHERE owner = ? AND content LIKE ?",
        (current_user, f"%{q}%"),
    ).fetchall()
    conn.close()
    return {"results": [{"id": r[0], "owner": r[1], "content": r[2]} for r in rows]}


# FIX 4: Object-level authorization check (prevents IDOR / BOLA)
@app.get("/notes/{note_id}")
def get_note(note_id: int, current_user: str = Depends(get_current_user)):
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT id, owner, content FROM notes WHERE id = ?", (note_id,)
    ).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Note not found")
    if row[1] != current_user:
        raise HTTPException(status_code=403, detail="Forbidden")
    return {"id": row[0], "owner": row[1], "content": row[2]}


# FIX 5: Canonicalize path and enforce strict base-directory containment
@app.get("/files", response_class=PlainTextResponse)
def read_file(name: str, current_user: str = Depends(get_current_user)):
    safe_name = Path(name).name  # reject directory separators early
    target = (FILES_DIR / safe_name).resolve()
    if not target.is_relative_to(FILES_DIR) or not target.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    return target.read_text(encoding="utf-8", errors="replace")
