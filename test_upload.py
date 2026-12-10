#!/usr/bin/env python3
"""functional test for the up-service. run on the box:
  UPLOAD_TOKEN_SECRET=$(grep ^UPLOAD_TOKEN_SECRET= up.env | cut -d= -f2) \
  python3 test_upload.py [base-url]
mints a token with the shared secret (same format as the vercel route),
uploads a test image, and checks storage + sidecar + serving + description.
also uploads a test wav + mp3 (audio is transcoded to mp3, no
description), a txt + a json (text/json get no description), video
(mp4/webm/mov, plus an audio-only mp4 that must land as audio), the new
audio formats (m4a/caf/aac/aiff, all transcoded to mp3), and checks
binary garbage still gets 415. descriptions are opt-in (describe=1);
without it an image gets description null.
public urls are one path per modality — /img/<id> /audio/<id> /vid/<id>
/txt/<id> (json is text: it lives under /txt/, served as
application/json) — with the old /<id>.<ext> shape still working.
video + audio fixtures live in tests/fixtures/ (generated with ffmpeg).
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

status, resp = post_multipart("/upload", {"token": token, "describe": "1"}, {"file": ("red.png", red_png(), "image/png")})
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
    # the clean url carries no extension, so the disposition names the
    # file with its real extension — a save lands as <id>.png
    try:
        with urllib.request.urlopen(BASE + f"/img/{fid}", timeout=15) as r:
            disp = r.headers.get("Content-Disposition") or ""
        check("img disposition names file", disp == f'inline; filename="{fid}.png"', disp)
    except urllib.error.HTTPError as e:
        check("img disposition names file", False, str(e.code))
    status, body = get(f"/audio/{fid}")
    check("image not under /audio", status == 404, str(status))
    status, body = get(f"/{fid}.json")
    check("sidecar serves", status == 200 and json.loads(body).get("id") == fid, f"{status} {body[:120]}")
    sc = json.loads(body) if status == 200 else {}
    check("sidecar kind image", sc.get("kind") == "image", str(sc))

# descriptions are opt-in: no describe field, no description. (this
# runs after the describe=1 checks above, so it can't clobber resp.)
status, resp = post_multipart("/upload", {"token": token}, {"file": ("red.png", red_png(), "image/png")})
check("image without describe gets no description", status == 200 and resp.get("description") is None and resp.get("describe_error") is None, f"{status} {resp}")

# audio: wav is transcoded to mp3 on the way in (universality), mp3
# stays as-is; neither gets a description step
wav = tiny_wav()
status, resp = post_multipart("/upload", {"token": token}, {"file": ("tone.wav", wav, "audio/wav")})
check("wav upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
check("wav no description", resp.get("description") is None and resp.get("describe_error") is None, str(resp))
check("wav transcoded to mp3", resp.get("content_type") == "audio/mpeg", str(resp.get("content_type")))
wfid = resp.get("id", "")
if wfid:
    status, ctype, body = get_headers(f"/audio/{wfid}")
    check("wav serves as mp3", status == 200 and (body[:3] == b"ID3" or (len(body) >= 2 and body[0] == 0xFF and body[1] in (0xFB, 0xF3, 0xF2))) and (ctype or "").startswith("audio/mpeg"), f"{status} {ctype} len={len(body)}")
    status, body = get(f"/{wfid}.mp3")
    check("wav stored as .mp3 (old shape)", status == 200, str(status))
    status, body = get(f"/{wfid}.json")
    sc = json.loads(body) if status == 200 else {}
    check("wav sidecar transcoded_from wav", status == 200 and sc.get("transcoded_from") == "wav" and sc.get("description") is None, f"{status} {sc}")

mp3 = tiny_mp3()
status, resp = post_multipart("/upload", {"token": token}, {"file": ("tone.mp3", mp3, "audio/mpeg")})
check("mp3 upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
check("mp3 no description", resp.get("description") is None and resp.get("describe_error") is None, str(resp))
check("mp3 content_type", resp.get("content_type") == "audio/mpeg", str(resp.get("content_type")))
mfid = resp.get("id", "")
if mfid:
    status, ctype, body = get_headers(f"/{mfid}.mp3")
    check("mp3 serves audio/mpeg", status == 200 and body == mp3 and (ctype or "").startswith("audio/mpeg"), f"{status} {ctype} len={len(body)}")

# the formats an iphone audio clip can actually be: m4a, caf, aac, aiff.
# all transcode to mp3; the fix for the dec 9 audio upload that 415'd.
FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests", "fixtures")
def is_mp3_bytes(b):
    return b[:3] == b"ID3" or (len(b) >= 2 and b[0] == 0xFF and b[1] in (0xFB, 0xF3, 0xF2))
for name, ext in (("test.m4a", "m4a"), ("test.caf", "caf"), ("test.aac", "aac"), ("test.aiff", "aiff"), ("test.wma", "wma")):
    p = os.path.join(FIX, name)
    if not os.path.isfile(p):
        check(f"{ext} fixture exists", False, p)
        continue
    data = open(p, "rb").read()
    status, resp = post_multipart("/upload", {"token": token}, {"file": (name, data, "audio/octet-stream")})
    check(f"{ext} upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
    check(f"{ext} transcoded to mp3", resp.get("content_type") == "audio/mpeg" and resp.get("url", "").endswith(f"/audio/{resp.get('id', '')}"), str(resp))
    afid = resp.get("id", "")
    if afid:
        status, ctype, body = get_headers(f"/audio/{afid}")
        check(f"{ext} serves as mp3", status == 200 and is_mp3_bytes(body) and (ctype or "").startswith("audio/mpeg"), f"{status} {ctype} len={len(body)}")
        status, body = get(f"/{afid}.json")
        sc = json.loads(body) if status == 200 else {}
        check(f"{ext} sidecar transcoded_from", sc.get("transcoded_from") == ext, str(sc))

# video: mp4/webm/mov from fixtures, one path /vid/, no description
for name, ext, ctype_want in (("test.mp4", "mp4", "video/mp4"), ("test.webm", "webm", "video/webm"), ("test.mov", "mov", "video/quicktime")):
    p = os.path.join(FIX, name)
    if not os.path.isfile(p):
        check(f"{ext} fixture exists", False, p)
        continue
    data = open(p, "rb").read()
    status, resp = post_multipart("/upload", {"token": token}, {"file": (name, data, "video/octet-stream")})
    check(f"{ext} upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
    check(f"{ext} url shape", resp.get("url", "").endswith(f"/vid/{resp.get('id', '')}"), str(resp.get("url")))
    check(f"{ext} no description", resp.get("description") is None and resp.get("describe_error") is None, str(resp))
    vfid = resp.get("id", "")
    if vfid:
        status, ctype, body = get_headers(f"/vid/{vfid}")
        check(f"{ext} serves {ctype_want}", status == 200 and body == data and (ctype or "").startswith(ctype_want), f"{status} {ctype} len={len(body)}")
        status, body = get(f"/audio/{vfid}")
        check(f"{ext} not under /audio", status == 404, str(status))
        status, body = get(f"/{vfid}.json")
        sc = json.loads(body) if status == 200 else {}
        check(f"{ext} sidecar kind video", sc.get("kind") == "video", str(sc))

# an audio-only mp4 (isom brand, moov with only a sound track) is audio,
# not video — the moov decides, not the ftyp brand
p = os.path.join(FIX, "audio-only.mp4")
if not os.path.isfile(p):
    check("audio-only.mp4 fixture exists", False, p)
else:
    data = open(p, "rb").read()
    status, resp = post_multipart("/upload", {"token": token}, {"file": ("audio-only.mp4", data, "video/mp4")})
    check("audio-only mp4 upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
    check("audio-only mp4 lands as audio", resp.get("url", "").endswith(f"/audio/{resp.get('id', '')}") and resp.get("content_type") == "audio/mpeg", str(resp))

# video cap: 100mb. a 51mb mp4 uploads fine (proves the read limit is
# past the old 50mb audio cap); a 101mb mp4 gets 413. the big one is
# streamed from disk, not built in memory — the box has 1gb of ram and
# a 201mb in-memory body oom-killed this test (dec 9).
def post_file_stream(path, fields, filename, ctype):
    import http.client
    from urllib.parse import urlparse
    u = urlparse(BASE)
    boundary = "----uptest1234"
    pre = b""
    for k, v in fields.items():
        pre += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode()
    pre += f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {ctype}\r\n\r\n".encode()
    post = b"\r\n--" + boundary.encode() + b"--\r\n"
    size = os.path.getsize(path)
    cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = cls(u.hostname, u.port or (443 if u.scheme == "https" else 80), timeout=180)
    conn.putrequest("POST", "/upload")
    conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
    conn.putheader("Content-Length", str(len(pre) + size + len(post)))
    conn.endheaders()
    conn.send(pre)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            conn.send(chunk)
    conn.send(post)
    r = conn.getresponse()
    return r.status, json.load(r)

mp4data = open(os.path.join(FIX, "test.mp4"), "rb").read() if os.path.isfile(os.path.join(FIX, "test.mp4")) else b""
if mp4data:
    mid = mp4data + b"\x00" * (51 * 1024 * 1024 - len(mp4data))
    status, resp = post_multipart("/upload", {"token": token}, {"file": ("mid.mp4", mid, "video/mp4")})
    check("51mb video upload 200", status == 200 and resp.get("ok"), f"{status} {resp}")
    big_path = "/tmp/big-video-test.mp4"
    with open(big_path, "wb") as f:
        f.write(mp4data)
        remaining = 101 * 1024 * 1024 - len(mp4data)
        chunk = b"\x00" * (1024 * 1024)
        while remaining > 0:
            f.write(chunk[:min(len(chunk), remaining)])
            remaining -= len(chunk)
    status, resp = post_file_stream(big_path, {"token": token}, "big.mp4", "video/mp4")
    check("101mb video 413", status == 413, str(status))
    os.remove(big_path)

print(f"\n{len(fails)} failures" if fails else "\nall checks passed")
sys.exit(1 if fails else 0)
