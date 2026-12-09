#!/usr/bin/env python3
"""up — a small generic upload service (images first, other file types later).

runs on the cloudzy box behind caddy at https://up.casuconsulto.click:8443.
the bouncer ui (hardchats) mints a short-lived upload token from the
vercel api (session-verified) and posts the file here directly — the
upload does not go through vercel, whose serverless body limit (4.5mb)
is too small for phone photos.

flow: POST /upload {file, token} -> the file is stored as-is at
/srv/projects/up/files/<random-id>.<ext> with a <id>.json sidecar ->
for images, the 343 harness (localhost:8085) describes it in one
sentence -> response {ok, id, url, description, ...}. the stored file
is never modified: downscaling/conversion happens only in memory, for
the describe call.

token format (shared with the vercel minting endpoint):
  <payload_b64url>.<sig_b64url>
  payload = compact json {"exp": <unix seconds>} (exp = now + 600)
  sig = HMAC-SHA256(UPLOAD_TOKEN_SECRET, payload_b64url), base64url, no padding.
the secret lives in up.env (600, oz-owned) and in the vercel project env
under the same name. never print it, never log it.
"""
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

try:
    from pillow_heif import register_heif_opener
    register_heif_opener()
    HEIF_OK = True
except Exception:
    HEIF_OK = False

from PIL import Image

SECRET = os.environ.get("UPLOAD_TOKEN_SECRET", "")
HARNESS_URL = os.environ.get("HARNESS_URL", "http://127.0.0.1:8085")
FILES_DIR = Path(os.environ.get("FILES_DIR", "/srv/projects/up/files"))
MAX_BYTES = int(os.environ.get("MAX_BYTES", "10485760"))
PUBLIC_BASE = os.environ.get("PUBLIC_BASE", "https://up.casuconsulto.click:8443")

if not SECRET:
    raise RuntimeError("UPLOAD_TOKEN_SECRET is not set (see up.env)")

FILES_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="up")

# CORS: the browser page lives at https://casuconsulto.click and posts
# here directly. a multipart/form-data post is CORS-safelisted, so the
# file would land server-side without this — but the browser refuses to
# let the page READ the response unless the response carries
# Access-Control-Allow-Origin. without this header the ui upload flow
# fails at the upload step even though the file arrived. the token is
# in the form body, not a header or cookie, so no credentials mode is
# needed and the origin list stays exactly one entry.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://casuconsulto.click"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


# ------------------------------------------------------------------ tokens --
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def verify_token(token: str) -> bool:
    """True if the token's HMAC checks out and it has not expired."""
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        want = _b64url(
            hmac.new(SECRET.encode(), payload_b64.encode(), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(sig_b64, want):
            return False
        payload = json.loads(_b64url_decode(payload_b64))
        exp = int(payload["exp"])
        return exp > int(time.time())
    except Exception:
        return False


# ------------------------------------------------------------------- types --
# magic-byte sniffing; the extension comes from the validated type, never
# from the user-supplied filename.
def sniff_image(data: bytes):
    if data[:3] == b"\xff\xd8\xff":
        return ("jpg", "image/jpeg")
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return ("png", "image/png")
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ("webp", "image/webp")
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return ("gif", "image/gif")
    if data[4:8] == b"ftyp" and data[8:12] in (
        b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1", b"heif",
    ):
        return ("heic", "image/heic")
    return None


def _harness_json(method: str, path: str, body=None, timeout=90):
    url = HARNESS_URL.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


REFUSAL_MARKERS = (
    "cannot see", "can't see", "cannot view", "can't view",
    "no image", "not provided", "provide the image",
    "unable to see", "unable to view", "i don't see",
    "don't have access", "cannot access", "no image has been",
)


# vision-capable families, as id patterns — the harness model list is
# negotiated at runtime and the cheapest match wins; no model name is
# hardcoded. gemini flash and gemma are multimodal; anything with
# "vision" in the id qualifies too.
VISION_PATTERNS = [
    re.compile(r"gemini.*flash|flash.*gemini", re.I),
    re.compile(r"gemma", re.I),
    re.compile(r"vision", re.I),
]


def _vision_candidates():
    """Cheapest vision-capable models from the harness list, input-cost order."""
    try:
        models = _harness_json("GET", "/v1/models", timeout=15).get("data", [])
    except Exception:
        return []
    cands = []
    for m in models:
        mid = str(m.get("id", ""))
        if not any(p.search(mid) for p in VISION_PATTERNS):
            continue
        pricing = m.get("pricing") or {}
        cost = pricing.get("input_per_1m_usd")
        cands.append((float("inf") if cost is None else float(cost), mid))
    cands.sort()
    return [mid for _, mid in cands]


def describe_image(stored_path: Path) -> tuple:
    """One-sentence description via the harness, or (None, error-note).

    the stored original is never touched: a downscaled jpeg copy is made
    in memory for the call only. on any failure the upload still succeeds
    — the description is a bonus, never a blocker.
    """
    try:
        with Image.open(stored_path) as im:
            im = im.convert("RGB")
            im.thumbnail((1568, 1568))
            buf = io.BytesIO()
            im.save(buf, "JPEG", quality=85)
        data_url = "data:image/jpeg;base64," + base64.b64encode(buf.getvalue()).decode()
    except Exception as e:
        return None, f"image prep failed: {e}"

    candidates = _vision_candidates()
    if not candidates:
        return None, "no vision-capable model in the harness list"
    for model in candidates[:3]:
        try:
            resp = _harness_json("POST", "/v1/chat/completions", {
                "model": model,
                "messages": [{
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Describe this image briefly in one sentence."},
                        {"type": "image_url", "image_url": {"url": data_url}},
                    ],
                }],
                "max_tokens": 120,
            }, timeout=90)
            text = (resp.get("choices") or [{}])[0].get("message", {}).get("content", "")
            text = (text or "").strip()
            lowered = text.lower()
            if not text:
                continue
            # a refusal is not a description: if the model got text only
            # it says so in many wordings ("cannot view", "no image has
            # been provided", ...). bias broad here — a false positive
            # just tries the next candidate, a false negative ships a
            # fake description, which must never happen.
            if any(m in lowered for m in REFUSAL_MARKERS):
                continue
            return text, None
        except Exception as e:
            continue
    return None, "describe failed on every vision candidate"


# ------------------------------------------------------------------ routes --
@app.get("/health")
def health():
    return {"ok": True}


@app.get("/")
def root():
    return {"service": "up", "ok": True}


@app.post("/upload")
def upload(file: UploadFile = File(...), token: str = Form(...)):
    if not verify_token(token):
        raise HTTPException(status_code=401, detail="bad or expired upload token")
    data = file.file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="file is over the 10mb limit")
    if not data:
        raise HTTPException(status_code=400, detail="empty file")
    sniffed = sniff_image(data)
    if sniffed is None:
        raise HTTPException(
            status_code=415,
            detail="only images are accepted for now (jpeg, png, webp, gif"
            + (", heic" if HEIF_OK else ", heic is not supported on this box yet") + ")",
        )
    ext, content_type = sniffed
    fid = secrets.token_hex(8)
    stored = FILES_DIR / f"{fid}.{ext}"
    stored.write_bytes(data)
    description, describe_error = describe_image(stored)
    sidecar = {
        "id": fid,
        "description": description,
        "describe_error": describe_error,
        "original_name": file.filename or "",
        "content_type": content_type,
        "size": len(data),
        "uploaded_at": datetime.now(timezone.utc).isoformat(),
    }
    (FILES_DIR / f"{fid}.json").write_text(json.dumps(sidecar, indent=2))
    url = f"{PUBLIC_BASE}/{fid}.{ext}"
    return {
        "ok": True,
        "id": fid,
        "url": url,
        "description": description,
        "describe_error": describe_error,
        "content_type": content_type,
        "size": len(data),
    }


@app.get("/{fid}.{ext}")
def serve_file(fid: str, ext: str):
    if not re.fullmatch(r"[0-9a-f]{16}", fid or ""):
        raise HTTPException(status_code=404, detail="not found")
    path = FILES_DIR / f"{fid}.{ext}"
    if not path.is_file() or path.suffix != f".{ext}":
        raise HTTPException(status_code=404, detail="not found")
    media = {
        "jpg": "image/jpeg", "png": "image/png", "webp": "image/webp",
        "gif": "image/gif", "heic": "image/heic",
    }.get(ext, "application/octet-stream")
    return FileResponse(path, media_type=media, headers={
        "Cache-Control": "public, max-age=31536000, immutable",
        "X-Content-Type-Options": "nosniff",
    })


@app.get("/{fid}.json")
def serve_sidecar(fid: str):
    if not re.fullmatch(r"[0-9a-f]{16}", fid or ""):
        raise HTTPException(status_code=404, detail="not found")
    path = FILES_DIR / f"{fid}.json"
    if not path.is_file():
        raise HTTPException(status_code=404, detail="not found")
    return FileResponse(path, media_type="application/json", headers={
        "Cache-Control": "public, max-age=31536000",
        "X-Content-Type-Options": "nosniff",
    })
