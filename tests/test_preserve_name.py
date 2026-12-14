#!/usr/bin/env python3
"""preserve-filename tests for the up-service (dec 13, 2026).

unit-level, small files only: imports main with a temp FILES_DIR and
a dummy secret, calls upload()/serve_* directly. run on the box:
  venv/bin/python3 tests/test_preserve_name.py
covers sanitize cases (path traversal, spaces, unicode, no
extension, very long, control chars, dotfiles), sidecar
preserved_name, returned url shape, content-disposition on both
serve paths, and default-off byte-identical behavior.
"""
import io
import json
import os
import sys
import tempfile
import wave
from pathlib import Path
from types import SimpleNamespace

os.environ["UPLOAD_TOKEN_SECRET"] = "test-secret-not-real"
os.environ["FILES_DIR"] = tempfile.mkdtemp(prefix="up-preserve-test-")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main  # noqa: E402

results = []


def check(name, ok, extra=""):
    results.append((ok, name, extra))


# --- sanitize ---------------------------------------------------------
s = main.sanitize_preserved_name
check("plain name kept", s("my track.mp3", "mp3") == "my track.mp3")
check("path traversal stripped to basename",
      s("../../etc/passwd.txt", "txt") == "passwd.txt")
check("windows path stripped", s(r"C:\Users\oz\song.wav", "mp3") == "song.mp3")
check("transcoded ext wins over original", s("take 3.wav", "mp3") == "take 3.mp3")
check("no extension gains stored ext", s("untitled take", "mp3") == "untitled take.mp3")
check("unicode + spaces readable", s("café del mar — remix.mp3", "mp3") == "café del mar — remix.mp3")
check("control chars stripped", s("bad\x00\x1fname\r\n.mp3", "mp3") == "badname.mp3")
check("dotfile leading dots stripped", s(".hidden.txt", "txt") == "hidden.txt")
check("very long stem capped at 100",
      s("a" * 300 + ".mp3", "mp3") == "a" * 100 + ".mp3")
check("empty name -> None", s("", "mp3") is None and s("...", "mp3") is None)
check("quotes stripped", s('say "hi".txt', "txt") == "say hi.txt")

# --- disposition --------------------------------------------------------
d = main.content_disposition("café del mar.mp3")
check("disposition: ascii fallback + rfc5987",
      'filename="cafe del mar.mp3"' in d and "filename*=UTF-8''caf%C3%A9%20del%20mar.mp3" in d, d)

# --- upload + serve, preserve on ---------------------------------------
def fake_upload(name, data):
    return SimpleNamespace(filename=name, file=io.BytesIO(data))


def tiny_wav():
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(b"\x00\x00" * 800)
    return buf.getvalue()


# token check is not under test here; mint a real one via the module's
# own format using the dummy secret.
import base64, hashlib, hmac, time  # noqa: E402


def mint():
    payload = json.dumps({"exp": int(time.time()) + 600}, separators=(",", ":")).encode()
    p = base64.urlsafe_b64encode(payload).rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(
        hmac.new(b"test-secret-not-real", p.encode(), hashlib.sha256).digest()
    ).rstrip(b"=").decode()
    return p + "." + sig


out = main.upload(file=fake_upload("my track.wav", tiny_wav()),
                  token=mint(), describe="0", preserve_name="1")
check("preserve on: filename returned with stored ext",
      out.get("filename", "").startswith("my track."), str(out))
check("preserve on: url carries readable name segment",
      out["url"].endswith("/my%20track." + out["filename"].rsplit(".", 1)[1]), out["url"])
sidecar = json.loads((main.FILES_DIR / f"{out['id']}.meta.json").read_text())
check("preserve on: sidecar preserved_name",
      sidecar.get("preserved_name") == out["filename"], str(sidecar.get("preserved_name")))
check("preserve on: original_name still recorded",
      sidecar.get("original_name") == "my track.wav")
resp = main.serve_modality("audio", out["id"])
check("serve: disposition carries preserved name",
      "my track." in resp.headers["content-disposition"],
      resp.headers["content-disposition"])
resp2 = main.serve_modality_named("audio", out["id"], "whatever.mp3")
check("named url segment serves same file",
      resp2.headers["content-disposition"] == resp.headers["content-disposition"])
ext = out["filename"].rsplit(".", 1)[1]
resp3 = main.serve_file(out["id"], ext)
check("old /<id>.<ext> path: disposition preserved too",
      "my track." in resp3.headers["content-disposition"],
      resp3.headers["content-disposition"])

# --- default off: unchanged ---------------------------------------------
out2 = main.upload(file=fake_upload("plain notes.txt", b"hello\n"),
                   token=mint(), describe="0", preserve_name="0")
check("off: no filename in response", "filename" not in out2, str(out2))
check("off: url is the clean modality shape",
      out2["url"].endswith("/txt/" + out2["id"]), out2["url"])
sidecar2 = json.loads((main.FILES_DIR / f"{out2['id']}.meta.json").read_text())
check("off: no preserved_name in sidecar", "preserved_name" not in sidecar2)
resp4 = main.serve_modality("txt", out2["id"])
check("off: disposition is id.ext as before",
      resp4.headers["content-disposition"].startswith(
          f'inline; filename="{out2["id"]}.txt"'),
      resp4.headers["content-disposition"])

fail = 0
for ok, name, extra in results:
    if not ok:
        fail += 1
    print(("PASS " if ok else "FAIL ") + name + ((" — " + extra) if extra and not ok else ""))
print(f"{len(results) - fail}/{len(results)} passed")
sys.exit(1 if fail else 0)
