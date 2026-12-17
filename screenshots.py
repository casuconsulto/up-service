#!/usr/bin/env python3
"""screenshot index — sqlite fts5 + embedding blobs, inside the up process.

oz dec 16 2026 21:42 cst: auto-upload every screenshot, harness
describes it, public-by-url is fine, zero-friction urls are the point.
the index lives in the up process (box is 1vcpu/961mb; a second daemon
for a sqlite file is waste) at FILES_DIR/../screenshots.db.

embedding honesty: the 343 harness has no embeddings route today
(/v1/embeddings 404s, verified dec 16), so the stored vector is a
local feature-hashing embedding (tokens + char trigrams, 384-dim,
signed hashing, l2-normalized). it is lexical, not truly semantic —
search blends fts5 bm25 (primary) with cosine over these vectors
(tie-break / fuzzy term overlap). when the harness gains an
embeddings route, re-embed rows from ocr+description and bump
EMBED_MODEL; the column + cosine code already fit a real model.
"""
import hashlib
import json
import math
import re
import sqlite3
import struct
import threading
from datetime import datetime, timezone
from pathlib import Path

EMBED_DIM = 384
EMBED_MODEL = "hash-ngram-384-v1"

_lock = threading.Lock()
_db_path = None


def init(db_path):
    global _db_path
    _db_path = Path(db_path)
    _db_path.parent.mkdir(parents=True, exist_ok=True)
    with _connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS screenshots (
            id TEXT PRIMARY KEY,
            sha256 TEXT UNIQUE NOT NULL,
            url TEXT NOT NULL,
            slug TEXT,
            ext TEXT,
            captured_at TEXT,
            uploaded_at TEXT,
            last_seen TEXT,
            source TEXT,
            app TEXT,
            title TEXT,
            width INTEGER,
            height INTEGER,
            size INTEGER,
            ocr TEXT,
            description TEXT,
            tags TEXT,
            privacy TEXT DEFAULT 'url',
            status TEXT DEFAULT 'uploaded',
            describe_error TEXT,
            describe_model TEXT,
            embedding BLOB,
            embed_model TEXT
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS screenshots_fts
            USING fts5(id UNINDEXED, text);
        """)
    return _db_path


def _connect():
    db = sqlite3.connect(str(_db_path), timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    return db


def _now():
    return datetime.now(timezone.utc).isoformat()


# ------------------------------------------------------------- embedding --
_TOKEN = re.compile(r"[a-z0-9][a-z0-9_.\-]*")


def embed_text(text: str):
    """384-dim signed feature-hashing vector over tokens + trigrams."""
    vec = [0.0] * EMBED_DIM
    lowered = (text or "").lower()
    feats = []
    for tok in _TOKEN.findall(lowered):
        feats.append((tok, 1.0))
        padded = "#" + tok + "#"
        for i in range(len(padded) - 2):
            feats.append((padded[i:i + 3], 0.35))
    for feat, weight in feats:
        h = hashlib.md5(feat.encode()).digest()
        idx = int.from_bytes(h[:4], "little") % EMBED_DIM
        sign = 1.0 if h[4] & 1 else -1.0
        vec[idx] += sign * weight
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def _pack(vec):
    return struct.pack("<%df" % len(vec), *vec)


def _unpack(blob):
    if not blob:
        return None
    n = len(blob) // 4
    return list(struct.unpack("<%df" % n, blob[:n * 4]))


def _cosine(a, b):
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b))


# ------------------------------------------------------------------ slug --
def slugify(text: str, max_len: int = 48) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    slug = slug[:max_len].rstrip("-")
    return slug or "screenshot"


# ------------------------------------------------------------------ rows --
_COLS = ("id sha256 url slug ext captured_at uploaded_at last_seen source "
         "app title width height size ocr description tags privacy status "
         "describe_error describe_model embed_model").split()


def _row_dict(row, score=None):
    out = {c: row[c] for c in _COLS}
    try:
        out["tags"] = json.loads(out["tags"] or "[]")
    except Exception:
        out["tags"] = []
    if score is not None:
        out["score"] = round(score, 4)
    return out


def _index_text(row):
    parts = [row.get("description") or "", row.get("ocr") or "",
             row.get("title") or "", row.get("app") or "",
             " ".join(row.get("tags") or []) if isinstance(
                 row.get("tags"), list) else (row.get("tags") or "")]
    return "\n".join(p for p in parts if p)


def _refresh_fts(db, row):
    db.execute("DELETE FROM screenshots_fts WHERE id = ?", (row["id"],))
    db.execute("INSERT INTO screenshots_fts (id, text) VALUES (?, ?)",
               (row["id"], _index_text(row)))


def get_by_sha(sha256: str):
    with _lock, _connect() as db:
        row = db.execute("SELECT * FROM screenshots WHERE sha256 = ?",
                         (sha256,)).fetchone()
        return _row_dict(row) if row else None


def get(fid: str):
    with _lock, _connect() as db:
        row = db.execute("SELECT * FROM screenshots WHERE id = ?",
                         (fid,)).fetchone()
        return _row_dict(row) if row else None


def insert(row: dict):
    row = dict(row)
    row.setdefault("uploaded_at", _now())
    row.setdefault("last_seen", row["uploaded_at"])
    row.setdefault("privacy", "url")
    row.setdefault("status", "uploaded")
    if isinstance(row.get("tags"), list):
        row["tags"] = json.dumps(row["tags"])
    vec = embed_text(_index_text(row))
    with _lock, _connect() as db:
        db.execute(
            "INSERT INTO screenshots (%s, embedding, embed_model) "
            "VALUES (%s, ?, ?)" % (", ".join(_COLS),
                                   ", ".join("?" * len(_COLS))),
            [row.get(c) for c in _COLS] + [_pack(vec), EMBED_MODEL])
        _refresh_fts(db, row)
    return get(row["id"])


def update(fid: str, **fields):
    allowed = set(_COLS) - {"id", "sha256"}
    fields = {k: v for k, v in fields.items() if k in allowed}
    if isinstance(fields.get("tags"), list):
        fields["tags"] = json.dumps(fields["tags"])
    if not fields:
        return get(fid)
    with _lock, _connect() as db:
        db.execute("UPDATE screenshots SET %s WHERE id = ?"
                   % ", ".join("%s = ?" % k for k in fields),
                   list(fields.values()) + [fid])
        row = db.execute("SELECT * FROM screenshots WHERE id = ?",
                         (fid,)).fetchone()
        if row is None:
            return None
        plain = _row_dict(row)
        vec = embed_text(_index_text(plain))
        db.execute("UPDATE screenshots SET embedding = ?, embed_model = ? "
                   "WHERE id = ?", (_pack(vec), EMBED_MODEL, fid))
        _refresh_fts(db, plain)
    return get(fid)


def touch(fid: str):
    with _lock, _connect() as db:
        db.execute("UPDATE screenshots SET last_seen = ? WHERE id = ?",
                   (_now(), fid))
    return get(fid)


def delete(fid: str):
    with _lock, _connect() as db:
        cur = db.execute("DELETE FROM screenshots WHERE id = ?", (fid,))
        db.execute("DELETE FROM screenshots_fts WHERE id = ?", (fid,))
        return cur.rowcount > 0


def recent(limit: int = 20):
    limit = max(1, min(int(limit), 100))
    with _lock, _connect() as db:
        rows = db.execute(
            "SELECT * FROM screenshots ORDER BY captured_at DESC, "
            "uploaded_at DESC LIMIT ?", (limit,)).fetchall()
    return [_row_dict(r) for r in rows]


def count():
    with _lock, _connect() as db:
        return db.execute("SELECT COUNT(*) FROM screenshots").fetchone()[0]


def search(query: str, limit: int = 20):
    """fts5 bm25 primary, hashing-vector cosine blended in."""
    limit = max(1, min(int(limit), 100))
    terms = _TOKEN.findall((query or "").lower())
    if not terms:
        return recent(limit)
    match = " OR ".join('"%s"' % t.replace('"', "") for t in terms[:16])
    qvec = embed_text(query)
    with _lock, _connect() as db:
        fts = {}
        try:
            for r in db.execute(
                    "SELECT id, bm25(screenshots_fts) AS rank "
                    "FROM screenshots_fts WHERE screenshots_fts MATCH ?",
                    (match,)):
                fts[r["id"]] = -float(r["rank"])  # bm25: lower=better
        except sqlite3.Error:
            fts = {}
        rows = db.execute("SELECT * FROM screenshots").fetchall()
    max_fts = max(fts.values()) if fts else 0.0
    scored = []
    for row in rows:
        cos = _cosine(qvec, _unpack(row["embedding"]))
        fts_norm = (fts.get(row["id"], 0.0) / max_fts) if max_fts else 0.0
        score = fts_norm + 0.5 * max(cos, 0.0)
        if row["id"] in fts or cos > 0.18:
            scored.append((score, row))
    scored.sort(key=lambda t: (-t[0], t[1]["captured_at"] or ""))
    return [_row_dict(row, score) for score, row in scored[:limit]]
