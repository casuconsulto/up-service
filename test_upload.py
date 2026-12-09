#!/usr/bin/env python3
"""functional test for the up-service. run on the box:
  UPLOAD_TOKEN_SECRET=$(grep ^UPLOAD_TOKEN_SECRET= up.env | cut -d= -f2) \
  python3 test_upload.py [base-url]
mints a token with the shared secret (same format as the vercel route),
uploads a test image, and checks storage + sidecar + serving + description.
also uploads a test wav + mp3 (audio gets no description), a txt + a json
(text/json get no description), and checks binary garbage still gets 415.
public urls are one path per modality — /img/<id> /audio/<id> /txt/<id>
(json is text: it lives under /txt/, served as application/json) — with
the old /<id>.<ext> shape still working.
"""
import base64
import hashlib
import hmac
import io
import json
import os
import struct
import sys
import time
import urllib.request
import urllib.error
import wave
import zlib

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8005"
SECRET = os.environ["UPLOAD_TOKEN_SECRET"]


def mint_token():
    payload = json.dumps({"exp": int(time.time()) + 600}, separators=(",", ":")).encode()
    p = base64.urlsafe_b64encode(payload).rstrip(b"=").decode()
    s = base64.urlsafe_b64encode(
        hmac.new(SECRET.encode(), p.encode(), hashlib.sha256).digest()
    ).rstrip(b"=").decode()
    return p + "." + s


def png_chunk(typ, data):
    c = struct.pack(">I", len(data)) + typ + data
    return c + struct.pack(">I", zlib.crc32(typ + data) & 0xffffffff)


def red_png(w=64, h=48):
    raw = b"".join(b"\x00" + b"\xff\x00\x00" * w for _ in range(h))
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", zlib.compress(raw)) + png_chunk(b"IEND", b"")


def get(path):
    try:
        with urllib.request.urlopen(BASE + path, timeout=15) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def get_headers(path):
    try:
        with urllib.request.urlopen(BASE + path, timeout=15) as r:
            return r.status, r.headers.get("Content-Type"), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type"), e.read()


def tiny_wav(seconds=0.1, rate=8000):
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(b"\x00\x00" * int(rate * seconds))
    return buf.getvalue()


def tiny_mp3():
    # minimal mp3: an ID3v2 header only — enough for the magic-byte sniff
    return b"ID3" + bytes([3, 0, 0]) + bytes([0, 0, 0, 0]) + b"\x00" * 16


def post_multipart(path, fields, files):
    boundary = "----uptest1234"
    body = b""
    for k, v in fields.items():
        body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode()
    for k, (name, data, ctype) in files.items():
        body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{name}\"\r\nContent-Type: {ctype}\r\n\r\n".encode() + data + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    req = urllib.request.Request(BASE + path, data=body, method="POST",
                                 headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


fails = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name, detail if not ok else "")
    if not ok:
        fails.append(name)


status, body = get("/health")
check("health ok", status == 200 and body == b'{"ok":true}', f"{status} {body[:80]}")

status, body = get("/nonexistent.png")
check("unknown file 404", status == 404, str(status))

token = mint_token()
status, resp = post_multipart("/upload", {"token": "bad.token"}, {"file": ("red.png", red_png(), "image/png")})
check("bad token 401", status == 401, str(status))

status, resp = post_multipart("/upload", {"token": token}, {"file": ("evil.exe", b"MZ" + b"\x00" * 64, "application/octet-stream")})
check("exe 415", status == 415, str(status))

status, resp = post_multipart("/upload", {"token": token}, {"file": ("junk.bin", b"\x00\xff\x89\xfe" * 16, "application/octet-stream")})
check("binary garbage 415", status == 415, str(status))

# text + json: accepted, no description, one path per modality
status, resp = post_multipart("/upload", {"token": token}, {"file": ("notes.txt", b"hello world\nsecond line\n", "text/plain")})
check("txt upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
check("txt url shape", resp.get("url", "").endswith(f"/txt/{resp.get('id', '')}"), str(resp.get("url")))
check("txt no description", resp.get("description") is None and resp.get("describe_error") is None, str(resp))
tfid = resp.get("id", "")
if tfid:
    status, ctype, body = get_headers(f"/txt/{tfid}")
    check("txt serves text/plain", status == 200 and body == b"hello world\nsecond line\n" and (ctype or "").startswith("text/plain"), f"{status} {ctype} len={len(body)}")
    status, body = get(f"/{tfid}.json")
    sc = json.loads(body) if status == 200 else {}
    check("txt sidecar kind text", sc.get("kind") == "text", str(sc))
    status, body = get(f"/img/{tfid}")
    check("txt not under /img", status == 404, str(status))

status, resp = post_multipart("/upload", {"token": token}, {"file": ("data.json", b'{"a": 1, "b": [2, 3]}', "application/json")})
check("json upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
check("json url shape (under /txt)", resp.get("url", "").endswith(f"/txt/{resp.get('id', '')}"), str(resp.get("url")))
check("json no description", resp.get("description") is None and resp.get("describe_error") is None, str(resp))
jfid = resp.get("id", "")
if jfid:
    status, ctype, body = get_headers(f"/txt/{jfid}")
    check("json serves application/json via /txt", status == 200 and body == b'{"a": 1, "b": [2, 3]}' and (ctype or "").startswith("application/json"), f"{status} {ctype} len={len(body)}")
    status, body = get(f"/json/{jfid}")
    check("no /json path anymore", status == 404, str(status))
    status, body = get(f"/img/{jfid}")
    check("json not under /img", status == 404, str(status))
    status, body = get(f"/{jfid}.json")
    sc = json.loads(body) if status == 200 else {}
    check("json sidecar kind text", sc.get("kind") == "text", str(sc))

# text cap: 5mb — a 6mb txt gets 413
status, resp = post_multipart("/upload", {"token": token}, {"file": ("big.txt", b"a" * (6 * 1024 * 1024), "text/plain")})
check("6mb txt 413", status == 413, str(status))

status, resp = post_multipart("/upload", {"token": token}, {"file": ("red.png", red_png(), "image/png")})
check("upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
url = resp.get("url", "")
fid = resp.get("id", "")
print("     url:", url, "| description:", resp.get("description"), "| describe_error:", resp.get("describe_error"))
check("url shape", url == f"{BASE}/img/{fid}" or url.endswith(f"/img/{fid}"), url)
# until the harness learns vision (stream 1), an honest null + error is
# the right answer; a refusal dressed up as a description is not.
# run with EXPECT_DESCRIPTION=1 once vision lands to assert a real one.
REFUSALS = ("cannot see", "can't see", "cannot view", "can't view",
            "no image", "not provided", "provide the image",
            "unable to see", "unable to view", "i don't see")
desc = resp.get("description") or ""
if os.environ.get("EXPECT_DESCRIPTION") == "1":
    check("description present", bool(desc), str(resp.get("describe_error")))
else:
    check("description honest (real or null, never a refusal)",
          (not desc and resp.get("describe_error"))
          or (desc and not any(m in desc.lower() for m in REFUSALS)),
          f"desc={desc!r} err={resp.get('describe_error')!r}")

if fid:
    path = "/" + url.split("/", 3)[-1] if "://" in url else url
    status, body = get(f"/{fid}.png")
    check("file serves (old shape)", status == 200 and body == red_png(), f"{status} len={len(body)}")
    status, body = get(f"/img/{fid}")
    check("file serves (/img shape)", status == 200 and body == red_png(), f"{status} len={len(body)}")
    status, body = get(f"/audio/{fid}")
    check("image not under /audio", status == 404, str(status))
    status, body = get(f"/{fid}.json")
    check("sidecar serves", status == 200 and json.loads(body).get("id") == fid, f"{status} {body[:120]}")
    sc = json.loads(body) if status == 200 else {}
    check("sidecar kind image", sc.get("kind") == "image", str(sc))

# audio: wav + mp3, no description step, correct content-type on serve
wav = tiny_wav()
status, resp = post_multipart("/upload", {"token": token}, {"file": ("tone.wav", wav, "audio/wav")})
check("wav upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
check("wav no description", resp.get("description") is None and resp.get("describe_error") is None, str(resp))
check("wav content_type", resp.get("content_type") == "audio/wav", str(resp.get("content_type")))
wfid = resp.get("id", "")
if wfid:
    status, ctype, body = get_headers(f"/{wfid}.wav")
    check("wav serves audio/wav", status == 200 and body == wav and (ctype or "").startswith("audio/wav"), f"{status} {ctype} len={len(body)}")
    status, ctype, body = get_headers(f"/audio/{wfid}")
    check("wav serves via /audio", status == 200 and body == wav and (ctype or "").startswith("audio/wav"), f"{status} {ctype} len={len(body)}")
    status, body = get(f"/{wfid}.json")
    sc = json.loads(body) if status == 200 else {}
    check("wav sidecar description null", status == 200 and sc.get("description") is None and sc.get("describe_error") is None, f"{status} {sc}")

mp3 = tiny_mp3()
status, resp = post_multipart("/upload", {"token": token}, {"file": ("tone.mp3", mp3, "audio/mpeg")})
check("mp3 upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
check("mp3 no description", resp.get("description") is None and resp.get("describe_error") is None, str(resp))
check("mp3 content_type", resp.get("content_type") == "audio/mpeg", str(resp.get("content_type")))
mfid = resp.get("id", "")
if mfid:
    status, ctype, body = get_headers(f"/{mfid}.mp3")
    check("mp3 serves audio/mpeg", status == 200 and body == mp3 and (ctype or "").startswith("audio/mpeg"), f"{status} {ctype} len={len(body)}")

print(f"\n{len(fails)} failures" if fails else "\nall checks passed")
sys.exit(1 if fails else 0)
