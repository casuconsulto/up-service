// screenshot index — sqlite fts5 + embedding blobs, inside the up process.
// javascript port of screenshots.py (oz 2026-12-31 python -> js, bun).
// same schema, same hash-ngram embedding, same scoring: existing
// screenshots.db rows read/write identically across the flip, and the
// python file stays on the box as rollback.
//
// embedding honesty (unchanged from the python): the 343 harness has no
// embeddings route, so the stored vector is a local feature-hashing
// embedding (tokens + char trigrams, 384-dim, signed hashing,
// l2-normalized). lexical, not truly semantic — search blends fts5 bm25
// (primary) with cosine over these vectors (tie-break / fuzzy overlap).
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";

export const EMBED_DIM = 384;
export const EMBED_MODEL = "hash-ngram-384-v1";

let db = null;
let dbPath = null;

export function init(path) {
  dbPath = path;
  mkdirSync(dirname(path), { recursive: true });
  db = new Database(path);
  db.exec("PRAGMA journal_mode=WAL");
  db.exec(`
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
        `);
  return dbPath;
}

// python datetime.now(timezone.utc).isoformat() shape
export function nowIso() {
  const d = new Date();
  const pad = (n, w = 2) => String(n).padStart(w, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}` +
    `T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}` +
    `.${pad(d.getUTCMilliseconds() * 1000, 6)}+00:00`;
}

// python json.dumps default (ensure_ascii, ", " / ": " separators)
export function pyJsonDumps(value, indent = null) {
  const escStr = (s) => JSON.stringify(s).replace(/[^\x20-\x7e]/g, (ch) =>
    "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
  const dump = (v, depth) => {
    if (v === null || v === undefined) return "null";
    if (typeof v === "string") return escStr(v);
    if (typeof v === "number" || typeof v === "boolean") return String(v);
    const pad = indent === null ? "" : " ".repeat(indent * (depth + 1));
    const closePad = indent === null ? "" : " ".repeat(indent * depth);
    const nl = indent === null ? "" : "\n";
    const itemSep = indent === null ? ", " : ",";
    if (Array.isArray(v)) {
      if (v.length === 0) return "[]";
      return "[" + nl + v.map((x) => pad + dump(x, depth + 1)).join(itemSep + nl) +
        nl + closePad + "]";
    }
    const entries = Object.entries(v);
    if (entries.length === 0) return "{}";
    return "{" + nl + entries.map(([k, x]) =>
      pad + escStr(k) + ": " + dump(x, depth + 1)).join(itemSep + nl) +
      nl + closePad + "}";
  };
  return dump(value, 0);
}

// ------------------------------------------------------------- embedding --
const TOKEN = /[a-z0-9][a-z0-9_.\-]*/g;

export function tokenize(text) {
  return (text || "").toLowerCase().match(TOKEN) || [];
}

export function embedText(text) {
  const vec = new Float64Array(EMBED_DIM);
  const feats = [];
  for (const tok of tokenize(text)) {
    feats.push([tok, 1.0]);
    const padded = "#" + tok + "#";
    for (let i = 0; i < padded.length - 2; i++) {
      feats.push([padded.slice(i, i + 3), 0.35]);
    }
  }
  for (const [feat, weight] of feats) {
    const h = createHash("md5").update(feat, "utf8").digest();
    const idx = h.readUInt32LE(0) % EMBED_DIM;
    const sign = (h[4] & 1) ? 1.0 : -1.0;
    vec[idx] += sign * weight;
  }
  let norm = 0;
  for (const v of vec) norm += v * v;
  norm = Math.sqrt(norm) || 1.0;
  return Array.from(vec, (v) => v / norm);
}

function pack(vec) {
  const buf = Buffer.alloc(vec.length * 4);
  vec.forEach((v, i) => buf.writeFloatLE(v, i * 4));
  return buf;
}

function unpack(blob) {
  if (!blob || blob.length === 0) return null;
  const n = Math.floor(blob.length / 4);
  const out = new Array(n);
  const buf = Buffer.from(blob.buffer, blob.byteOffset, blob.byteLength);
  for (let i = 0; i < n; i++) out[i] = buf.readFloatLE(i * 4);
  return out;
}

function cosine(a, b) {
  if (!a || !b || a.length !== b.length) return 0.0;
  let s = 0;
  for (let i = 0; i < a.length; i++) s += a[i] * b[i];
  return s;
}

// ------------------------------------------------------------------ slug --
export function slugify(text, maxLen = 48) {
  let slug = (text || "").toLowerCase().replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  slug = slug.slice(0, maxLen).replace(/-+$/, "");
  return slug || "screenshot";
}

// ------------------------------------------------------------------ rows --
export const COLS = ("id sha256 url slug ext captured_at uploaded_at last_seen source " +
  "app title width height size ocr description tags privacy status " +
  "describe_error describe_model embed_model").split(" ");

function rowDict(row, score = null) {
  const out = {};
  for (const c of COLS) out[c] = row[c] ?? null;
  try {
    out.tags = JSON.parse(out.tags || "[]");
  } catch {
    out.tags = [];
  }
  if (score !== null) out.score = Math.round(score * 10000) / 10000;
  return out;
}

function indexText(row) {
  const parts = [row.description || "", row.ocr || "",
    row.title || "", row.app || "",
    Array.isArray(row.tags) ? row.tags.join(" ") : (row.tags || "")];
  return parts.filter(Boolean).join("\n");
}

function refreshFts(row) {
  db.query("DELETE FROM screenshots_fts WHERE id = ?").run(row.id);
  db.query("INSERT INTO screenshots_fts (id, text) VALUES (?, ?)")
    .run(row.id, indexText(row));
}

export function getBySha(sha256) {
  const row = db.query("SELECT * FROM screenshots WHERE sha256 = ?").get(sha256);
  return row ? rowDict(row) : null;
}

export function get(fid) {
  const row = db.query("SELECT * FROM screenshots WHERE id = ?").get(fid);
  return row ? rowDict(row) : null;
}

export function insert(rowIn) {
  const row = { ...rowIn };
  row.uploaded_at ??= nowIso();
  row.last_seen ??= row.uploaded_at;
  row.privacy ??= "url";
  row.status ??= "uploaded";
  if (Array.isArray(row.tags)) row.tags = pyJsonDumps(row.tags);
  const vec = embedText(indexText(row));
  db.transaction(() => {
    db.query(
      `INSERT INTO screenshots (${COLS.join(", ")}, embedding, embed_model) ` +
      `VALUES (${COLS.map(() => "?").join(", ")}, ?, ?)`,
    ).run(...COLS.map((c) => row[c] ?? null), pack(vec), EMBED_MODEL);
    refreshFts(row);
  })();
  return get(row.id);
}

export function update(fid, fieldsIn) {
  const allowed = new Set(COLS.filter((c) => c !== "id" && c !== "sha256"));
  const fields = {};
  for (const [k, v] of Object.entries(fieldsIn)) {
    if (allowed.has(k)) fields[k] = v;
  }
  if (Array.isArray(fields.tags)) fields.tags = pyJsonDumps(fields.tags);
  if (Object.keys(fields).length === 0) return get(fid);
  let found = true;
  db.transaction(() => {
    db.query(
      `UPDATE screenshots SET ${Object.keys(fields).map((k) => `${k} = ?`).join(", ")} WHERE id = ?`,
    ).run(...Object.values(fields), fid);
    const row = db.query("SELECT * FROM screenshots WHERE id = ?").get(fid);
    if (!row) { found = false; return; }
    const plain = rowDict(row);
    const vec = embedText(indexText(plain));
    db.query("UPDATE screenshots SET embedding = ?, embed_model = ? WHERE id = ?")
      .run(pack(vec), EMBED_MODEL, fid);
    refreshFts(plain);
  })();
  return found ? get(fid) : null;
}

export function touch(fid) {
  db.query("UPDATE screenshots SET last_seen = ? WHERE id = ?").run(nowIso(), fid);
  return get(fid);
}

export function remove(fid) {
  let changes = 0;
  db.transaction(() => {
    changes = db.query("DELETE FROM screenshots WHERE id = ?").run(fid).changes;
    db.query("DELETE FROM screenshots_fts WHERE id = ?").run(fid);
  })();
  return changes > 0;
}

export function recent(limit = 20) {
  limit = Math.max(1, Math.min(Math.trunc(limit), 100));
  const rows = db.query(
    "SELECT * FROM screenshots ORDER BY captured_at DESC, uploaded_at DESC LIMIT ?",
  ).all(limit);
  return rows.map((r) => rowDict(r));
}

export function count() {
  return db.query("SELECT COUNT(*) AS c FROM screenshots").get().c;
}

export function search(query, limit = 20) {
  // fts5 bm25 primary, hashing-vector cosine blended in.
  limit = Math.max(1, Math.min(Math.trunc(limit), 100));
  const terms = tokenize(query || "");
  if (terms.length === 0) return recent(limit);
  const match = terms.slice(0, 16)
    .map((t) => `"${t.replace(/"/g, "")}"`).join(" OR ");
  const qvec = embedText(query);
  const fts = {};
  try {
    for (const r of db.query(
      "SELECT id, bm25(screenshots_fts) AS rank FROM screenshots_fts " +
      "WHERE screenshots_fts MATCH ?",
    ).all(match)) {
      fts[r.id] = -Number(r.rank); // bm25: lower=better
    }
  } catch {
    // python: sqlite error -> fts = {}
    for (const k of Object.keys(fts)) delete fts[k];
  }
  const rows = db.query("SELECT * FROM screenshots").all();
  const maxFts = Object.values(fts).length ? Math.max(...Object.values(fts)) : 0.0;
  const scored = [];
  for (const row of rows) {
    const cos = cosine(qvec, unpack(row.embedding));
    const ftsNorm = maxFts ? (fts[row.id] || 0.0) / maxFts : 0.0;
    const score = ftsNorm + 0.5 * Math.max(cos, 0.0);
    if (row.id in fts || cos > 0.18) scored.push([score, row]);
  }
  scored.sort((a, b) => {
    if (b[0] !== a[0]) return b[0] - a[0];
    const ca = a[1].captured_at || "", cb = b[1].captured_at || "";
    return ca < cb ? -1 : ca > cb ? 1 : 0;
  });
  return scored.slice(0, limit).map(([score, row]) => rowDict(row, score));
}
