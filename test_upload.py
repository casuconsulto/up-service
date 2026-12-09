#!/usr/bin/env python3
"""functional test for the up-service. run on the box:
  UPLOAD_TOKEN_SECRET=$(grep ^UPLOAD_TOKEN_SECRET= up.env | cut -d= -f2) \
  python3 test_upload.py [base-url]
mints a token with the shared secret (same format as the vercel route),
uploads a test image, and checks storage + sidecar + serving + description.
"""
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
import urllib.request
import urllib.error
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

status, resp = post_multipart("/upload", {"token": token}, {"file": ("notes.txt", b"hello", "text/plain")})
check("non-image 415", status == 415, str(status))

status, resp = post_multipart("/upload", {"token": token}, {"file": ("red.png", red_png(), "image/png")})
check("upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
url = resp.get("url", "")
fid = resp.get("id", "")
print("     url:", url, "| description:", resp.get("description"), "| describe_error:", resp.get("describe_error"))
check("url shape", url == f"{BASE}/{fid}.png" or url.endswith(f"/{fid}.png"), url)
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
    check("file serves", status == 200 and body == red_png(), f"{status} len={len(body)}")
    status, body = get(f"/{fid}.json")
    check("sidecar serves", status == 200 and json.loads(body).get("id") == fid, f"{status} {body[:120]}")

print(f"\n{len(fails)} failures" if fails else "\nall checks passed")
sys.exit(1 if fails else 0)
