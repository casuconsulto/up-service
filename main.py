#!/usr/bin/env python3
"""up — a small generic upload service (images + audio + video + text + json).

runs on the cloudzy box behind caddy at https://up.casuconsulto.click
(no port in the url — caddy holds 443, the service itself listens on
127.0.0.1:8005). the bouncer ui (hardchats) mints a short-lived upload
token from the vercel api (session-verified) and posts the file here
directly — the upload does not go through vercel, whose serverless
body limit (4.5mb) is too small for phone photos.

flow: POST /upload {file, token, describe?} -> the file is stored at
/srv/projects/up/files/<random-id>.<ext> with a <id>.meta.json sidecar
-> images are described by the 343 harness (localhost:8085) in one
sentence ONLY when describe=1 (opt-in, off by default); audio, video,
text and json never get a description (description null). audio is
transcoded to mp3 on the way in (ffmpeg, unless it is already mp3 or
the transcode fails — then the original is stored as-is), so every
audio link plays anywhere. the sidecar is .meta.json (not .json)
because a json upload is itself stored as <id>.json — a <id>.json
sidecar would overwrite the upload. older sidecars at <id>.json are
still read.

serving is one path per modality, no extension in the url:
  /img/<id>   /audio/<id>   /txt/<id>
json is text — a json file lives under /txt/ (served as
application/json, same as any file's stored content-type).
the old /<id>.<ext> shape still works. the sidecar stays at /<id>.json.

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
import shutil
import subprocess
import tempfile
import time
import unicodedata
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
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
MAX_AUDIO_BYTES = int(os.environ.get("MAX_AUDIO_BYTES", "52428800"))
MAX_VIDEO_BYTES = int(os.environ.get("MAX_VIDEO_BYTES", "104857600"))
MAX_TEXT_BYTES = int(os.environ.get("MAX_TEXT_BYTES", "5242880"))
PUBLIC_BASE = os.environ.get("PUBLIC_BASE", "https://up.casuconsulto.click")
# screenshot indexer (oz dec 16 2026): scoped bearer, POST /img only
# (+ search/recent/ingest/delete under /screenshots/). revocable by
# rotating INDEXER_TOKEN in up.env + restart. never logged.
INDEXER_TOKEN = os.environ.get("INDEXER_TOKEN", "")
SCREENSHOT_VISION_MODEL = os.environ.get(
    "SCREENSHOT_VISION_MODEL", "gemini-3.5-flash-lite")
SCREENSHOT_DB = os.environ.get(
    "SCREENSHOT_DB", str(FILES_DIR.parent / "screenshots.db"))

# one public path per modality — the url the upload response returns.
# json has no path of its own: it is text and lives under /txt/.
MODALITY_PATH = {"image": "img", "audio": "audio", "video": "vid", "text": "txt"}

if not SECRET:
    raise RuntimeError("UPLOAD_TOKEN_SECRET is not set (see up.env)")

FILES_DIR.mkdir(parents=True, exist_ok=True)

import screenshots as _shots
_shots.init(SCREENSHOT_DB)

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
    allow_origins=["https://casuconsulto.click",
                   "https://hardchats.casuconsulto.click",
                   "https://hardchats.preview.casuconsulto.click"],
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


def _box_children(data: bytes, start: int, end: int):
    # yield (type, payload_start, payload_end) for the boxes in
    # data[start:end]. malformed sizes stop the walk, they don't raise.
    off = start
    while off + 8 <= end:
        size = int.from_bytes(data[off:off + 4], "big")
        typ = data[off + 4:off + 8]
        header = 8
        if size == 1:
            if off + 16 > end:
                break
            size = int.from_bytes(data[off + 8:off + 16], "big")
            header = 16
        elif size == 0:
            size = end - off
        if size < header or off + size > end:
            break
        yield typ, off + header, off + size
        off += size


def _mp4_video_track(data: bytes):
    # True if an mp4/mov file has a video track, False if it has a moov
    # with only audio tracks, None if there is no moov to inspect.
    # an mp4 video almost always has an audio track too, so the video
    # track is what decides — not the presence of audio.
    for typ, s, e in _box_children(data, 0, len(data)):
        if typ != b"moov":
            continue
        for typ2, s2, e2 in _box_children(data, s, e):
            if typ2 != b"trak":
                continue
            for typ3, s3, e3 in _box_children(data, s2, e2):
                if typ3 != b"mdia":
                    continue
                for typ4, s4, e4 in _box_children(data, s3, e3):
                    if typ4 == b"hdlr" and e4 - s4 >= 12:
                        if data[s4 + 8:s4 + 12] == b"vide":
                            return True
        return False
    return None


def sniff_video(data: bytes):
    # webm / matroska: EBML header, doctype string early in the file.
    # (an audio-only webm is rare and still plays under /vid/.)
    if data[:4] == b"\x1a\x45\xdf\xa3" and len(data) >= 64:
        head = data[:64]
        if b"webm" in head:
            return ("webm", "video/webm")
        if b"matroska" in head:
            return ("mkv", "video/x-matroska")
    if len(data) >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12]
        # quicktime and the video-only mp4 brands are video outright.
        if brand == b"qt  ":
            return ("mov", "video/quicktime")
        if brand in (b"M4V ", b"avc1", b"3gp4", b"3gp5", b"3gp6", b"3gpp"):
            return ("mp4", "video/mp4")
        # the shared brands (isom/mp41/mp42/dash) are video unless the
        # file's moov proves it is audio-only. no moov to inspect
        # (fragmented mp4) defaults to video — that is the common case.
        if brand in (b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"dash"):
            if _mp4_video_track(data) is not False:
                return ("mp4", "video/mp4")
    return None


def sniff_audio(data: bytes):
    # mp3: ID3 tag or an mpeg frame sync (0xff 0xfb/0xf3/0xf2)
    if data[:3] == b"ID3":
        return ("mp3", "audio/mpeg")
    if len(data) >= 2 and data[0] == 0xFF and data[1] in (0xFB, 0xF3, 0xF2):
        return ("mp3", "audio/mpeg")
    # raw aac (ADTS): 0xfff1 / 0xfff9 — not an mp3 frame sync
    if len(data) >= 2 and data[0] == 0xFF and data[1] in (0xF1, 0xF9):
        return ("aac", "audio/aac")
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return ("wav", "audio/wav")
    if data[:4] == b"fLaC":
        return ("flac", "audio/flac")
    if data[:4] == b"OggS":
        # opus lives in an ogg container; OpusHead at offset 28 says so
        if data[28:36] == b"OpusHead":
            return ("opus", "audio/opus")
        return ("ogg", "audio/ogg")
    # apple core audio format (voice memos from some apps land as .caf)
    if data[:4] == b"caff":
        return ("caf", "audio/x-caf")
    # aiff: FORM....AIFF/AIFC
    if data[:4] == b"FORM" and data[8:12] in (b"AIFF", b"AIFC"):
        return ("aiff", "audio/aiff")
    # adaptive multi-rate (phone voice recorders): #!AMR / #!AMR-WB
    if data[:6] == b"#!AMR\n" or data[:9] == b"#!AMR-WB\n":
        return ("amr", "audio/amr")
    # windows media audio (asf container): 16-byte guid
    if data[:16] == bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c"):
        return ("wma", "audio/x-ms-wma")
    if data[4:8] == b"ftyp" and data[8:12] in (
        b"M4A ", b"M4B ", b"M4P ", b"isom", b"iso2", b"iso3",
        b"mp41", b"mp42", b"dash",
    ):
        # the shared brands are audio only when the moov proves there
        # is no video track; sniff_video already claimed the rest.
        # the m4a-only brands are audio outright.
        brand = data[8:12]
        if brand in (b"M4A ", b"M4B ", b"M4P ") or _mp4_video_track(data) is False:
            return ("m4a", "audio/mp4")
    return None


def sniff_text(data: bytes):
    # json first: it is text too, but it gets its own path.
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "\x00" in text:
        return None
    stripped = text.strip()
    if stripped:
        try:
            json.loads(stripped)
            return ("json", "application/json")
        except Exception:
            pass
    # plain text: no control chars besides tab / newline / return.
    if any(ord(c) < 32 and c not in "\t\n\r" for c in text):
        return None
    return ("txt", "text/plain")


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


def transcode_to_mp3(data: bytes, ext: str):
    """Transcode audio bytes to mp3, or None if it can't be done.

    ffmpeg on temp files, not pipes — mp4/m4a with the moov at the end
    needs seeking, which a pipe can't do. a failure never fails the
    upload: the caller stores the original instead. mp3 in is never
    re-encoded (the caller skips this for ext == "mp3").
    """
    if shutil.which("ffmpeg") is None:
        return None
    try:
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, f"in.{ext}")
            dst = os.path.join(td, "out.mp3")
            with open(src, "wb") as f:
                f.write(data)
            r = subprocess.run(
                ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
                 "-i", src, "-vn", "-c:a", "libmp3lame", "-q:a", "2", dst],
                capture_output=True, timeout=120)
            if r.returncode != 0:
                return None
            with open(dst, "rb") as f:
                return f.read()
    except Exception:
        return None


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



# ------------------------------------------------------- preserved names --
# preserve filename (oz, dec 13, 2026): opt-in per upload
# (preserve_name=1 from the ui toggle, off by default). the stored
# file keeps its random id — the preserved name lives in the sidecar,
# the content-disposition, and the returned url's last path segment
# (/audio/<id>/<name>), so downloads and players show the real name
# and the channel link reads like the track it is. the name never
# touches a storage path.
def sanitize_preserved_name(raw: str, stored_ext: str):
    """A display-safe version of the original filename, or None.

    path components and control/format chars are stripped, leading
    dots/spaces go, unicode and spaces stay readable, the stem is
    capped at 100 chars, and the extension is always the stored
    file's real one (a wav transcoded to mp3 preserves as .mp3, a
    name with no extension gains the stored one)."""
    name = str(raw or "").replace("\\", "/").split("/")[-1]
    name = "".join(
        ch for ch in name
        if unicodedata.category(ch) not in ("Cc", "Cf") and ch not in '"<>'
    )
    name = name.strip().lstrip(".").strip()
    stem, dot, _ext = name.rpartition(".")
    if not dot or not stem:
        stem = name
    stem = stem.strip().rstrip(".").strip()
    if not stem:
        return None
    stem = stem[:100].rstrip(".").strip()
    if not stem:
        return None
    return f"{stem}.{stored_ext}"


def content_disposition(name: str) -> str:
    """inline disposition carrying a possibly-unicode name: an ascii
    fallback (accents folded, the rest underscored) for old clients
    plus the RFC 5987 filename* form everyone modern reads."""
    fallback = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    fallback = re.sub(r"[^A-Za-z0-9._ -]+", "_", fallback).strip() or "file"
    return (
        f'inline; filename="{fallback}"; '
        f"filename*=UTF-8''{quote(name, safe='')}"
    )

# ------------------------------------------------- screenshot indexer --
# oz dec 16 2026 21:42 cst: every screenshot auto-uploads, harness
# describes it, public-by-url fine, urls easily is the point. deck
# (windows) POSTs the image + capture metadata with the scoped
# indexer bearer; the url comes back immediately, description/ocr/
# tags land async via one worker thread and update sidecar + index
# + slug. png/jpeg transcode to webp q90 box-side when smaller
# (box disk); originals are not kept for indexer uploads.
import queue as _queue
import threading as _threading

_shot_queue = _queue.Queue()


def _require_indexer(authorization):
    if not INDEXER_TOKEN:
        raise HTTPException(status_code=503,
                            detail="indexer not configured")
    want = "Bearer " + INDEXER_TOKEN
    if not authorization or not hmac.compare_digest(authorization, want):
        raise HTTPException(status_code=401,
                            detail="bad indexer credential")


def _shot_sidecar(fid):
    path = FILES_DIR / f"{fid}.meta.json"
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def _write_sidecar(fid, sidecar):
    (FILES_DIR / f"{fid}.meta.json").write_text(
        json.dumps(sidecar, indent=2))


def describe_screenshot(stored_path: Path):
    """(fields dict, error) via harness vision, explicit model.

    one call returns description + tags + ocr transcription, so ocr
    is box-side by default; deck may still send its own ocr text at
    upload/ingest, which wins over the model's transcription.
    cost: gemini-3.5-flash-lite $0.10/1m input tokens; a downscaled
    screenshot is ~1-2k tokens, so ~$0.0002/shot.
    """
    try:
        with Image.open(stored_path) as im:
            im = im.convert("RGB")
            im.thumbnail((1568, 1568))
            buf = io.BytesIO()
            im.save(buf, "JPEG", quality=85)
        data_url = ("data:image/jpeg;base64,"
                    + base64.b64encode(buf.getvalue()).decode())
    except Exception as e:
        return None, f"image prep failed: {e}"
    prompt = (
        "This is a screenshot. Reply with ONLY a JSON object: "
        '{"description": "one or two sentences: what app/screen this '
        'is and what is happening", "tags": ["3-8 short lowercase '
        'tags"], "ocr": "transcribe the visible text, up to 2000 '
        'chars, most important first"}')
    try:
        resp = _harness_json("POST", "/v1/chat/completions", {
            "model": SCREENSHOT_VISION_MODEL,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": prompt},
                    {"type": "image_url",
                     "image_url": {"url": data_url}},
                ],
            }],
            "max_tokens": 900,
        }, timeout=90)
        text = ((resp.get("choices") or [{}])[0].get("message", {})
                .get("content", "") or "").strip()
    except Exception as e:
        return None, f"harness describe failed: {e.__class__.__name__}"
    if not text or any(m in text.lower() for m in REFUSAL_MARKERS):
        return None, "describe refused/empty"
    fields = {"description": text, "tags": [], "ocr": ""}
    m = re.search(r"\{.*\}", text, re.S)
    if m:
        try:
            parsed = json.loads(m.group(0))
            fields["description"] = str(
                parsed.get("description") or text).strip()
            fields["tags"] = [str(t).lower()[:40] for t in
                              (parsed.get("tags") or [])][:8]
            fields["ocr"] = str(parsed.get("ocr") or "")[:4000]
        except Exception:
            pass
    return fields, None


def _shot_worker():
    while True:
        fid = _shot_queue.get()
        try:
            row = _shots.get(fid)
            if not row:
                continue
            stored = FILES_DIR / f"{fid}.{row['ext']}"
            fields, error = describe_screenshot(stored)
            if fields is None:
                _shots.update(fid, status="describe_failed",
                              describe_error=error,
                              describe_model=SCREENSHOT_VISION_MODEL)
                continue
            slug = _shots.slugify(fields["description"])
            named = f"{slug}.{row['ext']}"
            url = f"{PUBLIC_BASE}/img/{fid}/{quote(named, safe='')}"
            update = {
                "description": fields["description"],
                "tags": fields["tags"],
                "slug": slug,
                "url": url,
                "status": "described",
                "describe_error": None,
                "describe_model": SCREENSHOT_VISION_MODEL,
            }
            if not row.get("ocr"):
                update["ocr"] = fields["ocr"]
            _shots.update(fid, **update)
            sidecar = _shot_sidecar(fid)
            sidecar.update({
                "description": fields["description"],
                "tags": fields["tags"],
                "ocr": update.get("ocr", row.get("ocr")),
                "slug": slug,
                "preserved_name": named,
                "describe_model": SCREENSHOT_VISION_MODEL,
            })
            _write_sidecar(fid, sidecar)
        except Exception:
            pass  # worker must never die; row stays 'uploaded'
        finally:
            _shot_queue.task_done()


_threading.Thread(target=_shot_worker, daemon=True,
                  name="screenshot-describe").start()


@app.post("/img")
def indexer_upload(file: UploadFile = File(...),
                   captured_at: str = Form(""),
                   source: str = Form("folder"),
                   app_name: str = Form("", alias="app"),
                   title: str = Form(""),
                   ocr: str = Form(""),
                   privacy: str = Form("url"),
                   sha256: str = Form(""),
                   authorization: str = Header(None)):
    """Scoped indexer upload: images only, url back immediately."""
    _require_indexer(authorization)
    data = file.file.read(MAX_BYTES + 1)
    if not data:
        raise HTTPException(status_code=400, detail="empty file")
    if len(data) > MAX_BYTES:
        raise HTTPException(status_code=413,
                            detail="file is over the 10mb limit")
    sniffed = sniff_image(data)
    if sniffed is None:
        raise HTTPException(status_code=415,
                            detail="indexer accepts images only")
    ext, content_type = sniffed
    digest = hashlib.sha256(data).hexdigest()
    existing = _shots.get_by_sha(digest)
    if existing:
        row = _shots.touch(existing["id"])
        return {"ok": True, "deduped": True, "id": row["id"],
                "url": row["url"], "status": row["status"]}
    width = height = None
    try:
        with Image.open(io.BytesIO(data)) as im:
            width, height = im.size
            if ext in ("png", "jpg"):
                buf = io.BytesIO()
                im.convert("RGB").save(buf, "WEBP", quality=90)
                if len(buf.getvalue()) < len(data):
                    data = buf.getvalue()
                    ext, content_type = "webp", "image/webp"
    except Exception:
        raise HTTPException(status_code=415, detail="unreadable image")
    fid = secrets.token_hex(12)  # 24 hex: longer than legacy 16
    (FILES_DIR / f"{fid}.{ext}").write_bytes(data)
    stamp = (captured_at or datetime.now(timezone.utc).isoformat())
    slug = _shots.slugify(
        re.sub(r"[^0-9]+", "-", stamp)[:16] + " " + (app_name or title))
    named = f"{slug}.{ext}"
    url = f"{PUBLIC_BASE}/img/{fid}/{quote(named, safe='')}"
    sidecar = {
        "id": fid, "kind": "image", "description": None,
        "describe_error": None, "original_name": file.filename or "",
        "content_type": content_type, "size": len(data),
        "uploaded_at": datetime.now(timezone.utc).isoformat(),
        "captured_at": stamp, "source": source, "app": app_name,
        "title": title, "ocr": ocr or None, "tags": [],
        "privacy": privacy, "slug": slug, "preserved_name": named,
        "sha256": digest, "width": width, "height": height,
        "screenshot": True,
    }
    _write_sidecar(fid, sidecar)
    row = _shots.insert({
        "id": fid, "sha256": digest, "url": url, "slug": slug,
        "ext": ext, "captured_at": stamp, "source": source,
        "app": app_name, "title": title, "width": width,
        "height": height, "size": len(data), "ocr": ocr or None,
        "privacy": privacy, "status": "uploaded",
    })
    _shot_queue.put(fid)
    return {"ok": True, "deduped": False, "id": fid, "url": url,
            "status": row["status"]}


@app.get("/screenshots/search")
def screenshots_search(q: str = "", limit: int = 20,
                       authorization: str = Header(None)):
    _require_indexer(authorization)
    return {"ok": True, "query": q,
            "results": _shots.search(q, limit)}


@app.get("/screenshots/recent")
def screenshots_recent(limit: int = 20,
                       authorization: str = Header(None)):
    _require_indexer(authorization)
    return {"ok": True, "results": _shots.recent(limit)}


@app.get("/screenshots/{fid}")
def screenshots_get(fid: str, authorization: str = Header(None)):
    _require_indexer(authorization)
    row = _shots.get(fid)
    if not row:
        raise HTTPException(status_code=404, detail="not found")
    return {"ok": True, "result": row}


@app.post("/screenshots/ingest")
async def screenshots_ingest(request: Request,
                             authorization: str = Header(None)):
    """Metadata update by id or sha256 (deck ocr, privacy flip)."""
    _require_indexer(authorization)
    body = await request.json()
    row = None
    if body.get("id"):
        row = _shots.get(str(body["id"]))
    elif body.get("sha256"):
        row = _shots.get_by_sha(str(body["sha256"]))
    if not row:
        raise HTTPException(status_code=404, detail="not found")
    fields = {k: body[k] for k in
              ("ocr", "title", "app", "source", "captured_at",
               "privacy", "description", "tags") if k in body}
    updated = _shots.update(row["id"], **fields)
    sidecar = _shot_sidecar(row["id"])
    sidecar.update({k: v for k, v in fields.items()})
    _write_sidecar(row["id"], sidecar)
    return {"ok": True, "result": updated}


@app.delete("/screenshots/{fid}")
def screenshots_delete(fid: str, authorization: str = Header(None)):
    _require_indexer(authorization)
    row = _shots.get(fid)
    if not row:
        raise HTTPException(status_code=404, detail="not found")
    for path in FILES_DIR.glob(f"{fid}.*"):
        path.unlink(missing_ok=True)
    _shots.delete(fid)
    return {"ok": True, "deleted": fid}


# ------------------------------------------------------------------ routes --
@app.get("/health")
def health():
    return {"ok": True}


@app.get("/")
def root():
    return {"service": "up", "ok": True}


@app.post("/upload")
def upload(file: UploadFile = File(...), token: str = Form(...), describe: str = Form("0"), preserve_name: str = Form("0")):
    if not verify_token(token):
        raise HTTPException(status_code=401, detail="bad or expired upload token")
    # read up to the largest cap + 1 — the cap check below is per kind,
    # so the read has to cover the biggest one (video, 200mb).
    data = file.file.read(MAX_VIDEO_BYTES + 1)
    if not data:
        raise HTTPException(status_code=400, detail="empty file")
    sniffed = sniff_image(data)
    kind = "image" if sniffed else None
    if sniffed is None:
        # video before audio: an mp4 video shares ftyp brands with m4a,
        # and the video track is what tells them apart.
        sniffed = sniff_video(data)
        kind = "video" if sniffed else None
    if sniffed is None:
        sniffed = sniff_audio(data)
        kind = "audio" if sniffed else None
    if sniffed is None:
        # text and json: sniff_text returns ("txt", ...) or ("json", ...)
        # for storage, but the kind is "text" for both — json has no
        # path of its own, it lives under /txt/.
        sniffed = sniff_text(data)
        kind = "text" if sniffed else None
    if sniffed is None:
        raise HTTPException(
            status_code=415,
            detail="only images, audio, video, text and json are accepted (jpeg, png, webp, gif"
            + (", heic" if HEIF_OK else ", heic is not supported on this box yet")
            + "; mp3, wav, flac, ogg, m4a, opus, caf, aac, aiff, amr, wma"
            + "; mp4, webm, mov, mkv; txt, json)",
        )
    ext, content_type = sniffed
    # caps are per kind: images 10mb, audio 50mb, video 100mb, text/json 5mb.
    # video is 100mb, not 200 — the box has 1gb of ram and the upload is
    # read into memory, so a 200mb cap oom-killed the test (dec 9).
    # streaming the upload to disk instead would lift it; not worth it
    # for chat clips.
    cap = {"image": MAX_BYTES, "audio": MAX_AUDIO_BYTES, "video": MAX_VIDEO_BYTES}.get(kind, MAX_TEXT_BYTES)
    if len(data) > cap:
        raise HTTPException(
            status_code=413,
            detail=f"file is over the {cap // 1048576}mb limit",
        )
    # audio goes out as mp3 for universality: transcode unless it is
    # already mp3, and keep the original if the transcode fails.
    transcoded_from = None
    if kind == "audio" and ext != "mp3":
        mp3 = transcode_to_mp3(data, ext)
        if mp3 is not None:
            transcoded_from = ext
            data = mp3
            ext = "mp3"
            content_type = "audio/mpeg"
    fid = secrets.token_hex(8)
    stored = FILES_DIR / f"{fid}.{ext}"
    stored.write_bytes(data)
    # descriptions are opt-in (describe=1) and images only — off by
    # default. everything else gets no description step, never a
    # harness call.
    want_describe = describe.strip().lower() in ("1", "true", "yes", "on")
    if kind == "image" and want_describe:
        description, describe_error = describe_image(stored)
    else:
        description, describe_error = None, None
    sidecar = {
        "id": fid,
        "kind": kind,
        "description": description,
        "describe_error": describe_error,
        "original_name": file.filename or "",
        "content_type": content_type,
        "size": len(data),
        "uploaded_at": datetime.now(timezone.utc).isoformat(),
    }
    if transcoded_from:
        sidecar["transcoded_from"] = transcoded_from
    preserved = None
    if preserve_name.strip().lower() in ("1", "true", "yes", "on"):
        preserved = sanitize_preserved_name(file.filename or "", ext)
    if preserved:
        sidecar["preserved_name"] = preserved
    (FILES_DIR / f"{fid}.meta.json").write_text(json.dumps(sidecar, indent=2))
    url = f"{PUBLIC_BASE}/{MODALITY_PATH[kind]}/{fid}"
    if preserved:
        url += "/" + quote(preserved, safe="")
    out = {
        "ok": True,
        "id": fid,
        "url": url,
        "description": description,
        "describe_error": describe_error,
        "content_type": content_type,
        "size": len(data),
    }
    if preserved:
        out["filename"] = preserved
    return out


# kind by stored extension — only for sidecars written before the kind
# field existed (dec 9); new uploads always carry kind in the sidecar.
KIND_BY_EXT = {
    "jpg": "image", "png": "image", "webp": "image", "gif": "image", "heic": "image",
    "mp3": "audio", "wav": "audio", "flac": "audio", "ogg": "audio", "m4a": "audio", "opus": "audio",
    "caf": "audio", "aac": "audio", "aiff": "audio", "amr": "audio", "wma": "audio",
    "mp4": "video", "webm": "video", "mov": "video", "mkv": "video",
    "txt": "text", "json": "text",
}


@app.get("/{modality}/{fid}")
def serve_modality(modality: str, fid: str):
    # one path per modality: /img/<id> /audio/<id> /vid/<id> /txt/<id>
    # (json lives under /txt/ — it is text).
    # the file is looked up from the sidecar, so the url carries no
    # extension; the sidecar's content_type is what gets served.
    if modality not in MODALITY_PATH.values():
        raise HTTPException(status_code=404, detail="not found")
    if not re.fullmatch(r"[0-9a-f]{16,32}", fid or ""):
        raise HTTPException(status_code=404, detail="not found")
    sidecar_path = FILES_DIR / f"{fid}.meta.json"
    if not sidecar_path.is_file():
        sidecar_path = FILES_DIR / f"{fid}.json"
    if not sidecar_path.is_file():
        raise HTTPException(status_code=404, detail="not found")
    try:
        sidecar = json.loads(sidecar_path.read_text())
    except Exception:
        raise HTTPException(status_code=404, detail="not found")
    # the stored file is everything matching <fid>.* except the sidecar
    # itself — a json upload is stored as <fid>.json, so the exclusion
    # has to be by the sidecar's actual name, not by suffix.
    matches = [p for p in FILES_DIR.glob(f"{fid}.*") if p.name != sidecar_path.name]
    if len(matches) != 1:
        raise HTTPException(status_code=404, detail="not found")
    kind = sidecar.get("kind") or KIND_BY_EXT.get(matches[0].suffix.lstrip("."), "")
    if MODALITY_PATH.get(kind) != modality:
        raise HTTPException(status_code=404, detail="not found")
    # the url carries no extension, so a save from it would land
    # extensionless — the disposition names the file with its real
    # extension. still inline: it displays in the browser as before.
    return FileResponse(matches[0], media_type=sidecar.get("content_type", "application/octet-stream"), headers={
        "Cache-Control": "public, max-age=31536000, immutable",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": content_disposition(
            sidecar.get("preserved_name")
            or f"{fid}.{matches[0].suffix.lstrip('.')}"
        ),
    })


# the preserved-name url shape: /audio/<id>/<name>. the name segment
# is display only — lookup is by id, disposition by sidecar — so a
# renamed or mangled segment still serves the same file.
@app.get("/{modality}/{fid}/{name}")
def serve_modality_named(modality: str, fid: str, name: str):
    return serve_modality(modality, fid)


# the sidecar route must register BEFORE serve_file: /<fid>.json also
# matches /<fid>.<ext> with ext=json, and fastapi takes the first match.
# (before dec 9 this was masked — the sidecar itself lived at <fid>.json,
# so serve_file found it and served it by accident.)
@app.get("/{fid}.json")
def serve_sidecar(fid: str):
    if not re.fullmatch(r"[0-9a-f]{16,32}", fid or ""):
        raise HTTPException(status_code=404, detail="not found")
    path = FILES_DIR / f"{fid}.meta.json"
    if not path.is_file():
        path = FILES_DIR / f"{fid}.json"
    if not path.is_file():
        raise HTTPException(status_code=404, detail="not found")
    return FileResponse(path, media_type="application/json", headers={
        "Cache-Control": "public, max-age=31536000",
        "X-Content-Type-Options": "nosniff",
    })


@app.get("/{fid}.{ext}")
def serve_file(fid: str, ext: str):
    if not re.fullmatch(r"[0-9a-f]{16,32}", fid or ""):
        raise HTTPException(status_code=404, detail="not found")
    path = FILES_DIR / f"{fid}.{ext}"
    if not path.is_file() or path.suffix != f".{ext}":
        raise HTTPException(status_code=404, detail="not found")
    media = {
        "jpg": "image/jpeg", "png": "image/png", "webp": "image/webp",
        "gif": "image/gif", "heic": "image/heic",
        "mp3": "audio/mpeg", "wav": "audio/wav", "flac": "audio/flac",
        "ogg": "audio/ogg", "m4a": "audio/mp4", "opus": "audio/opus",
    }.get(ext, "application/octet-stream")
    # same disposition as the modality path: the url ext is the real
    # stored extension (the file has to exist for this to run), so a
    # save lands with the right name — the preserved original when
    # the upload opted into keeping it.
    disp_name = f"{fid}.{ext}"
    try:
        sidecar = json.loads((FILES_DIR / f"{fid}.meta.json").read_text())
        if sidecar.get("preserved_name"):
            disp_name = sidecar["preserved_name"]
    except Exception:
        pass
    return FileResponse(path, media_type=media, headers={
        "Cache-Control": "public, max-age=31536000, immutable",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": content_disposition(disp_name),
    })
