"""screenshot indexer tests: auth scope, dedupe, slug, search, sidecar."""
import io
import json
import os
import sys
import tempfile

os.environ.setdefault("UPLOAD_TOKEN_SECRET", "test-secret")
os.environ.setdefault("INDEXER_TOKEN", "test-indexer-token")
_tmp = tempfile.mkdtemp()
os.environ.setdefault("FILES_DIR", os.path.join(_tmp, "files"))
os.environ.setdefault("SCREENSHOT_DB", os.path.join(_tmp, "shots.db"))

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient  # noqa: E402
from PIL import Image, ImageDraw  # noqa: E402

import main  # noqa: E402
import screenshots  # noqa: E402

AUTH = {"Authorization": "Bearer test-indexer-token"}


def png_bytes(text="deck crash error dialog", color=(30, 30, 60)):
    im = Image.new("RGB", (800, 450), color)
    d = ImageDraw.Draw(im)
    d.rectangle([50, 50, 750, 400], fill=(240, 240, 240))
    d.text((80, 100), text, fill=(0, 0, 0))
    buf = io.BytesIO()
    im.save(buf, "PNG")
    return buf.getvalue()


def client(monkeypatch=None):
    return TestClient(main.app)


def test_auth_scope():
    c = client()
    data = png_bytes()
    r = c.post("/img", files={"file": ("s.png", data, "image/png")})
    assert r.status_code == 401
    r = c.post("/img", files={"file": ("s.png", data, "image/png")},
               headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401
    r = c.get("/screenshots/search", params={"q": "x"})
    assert r.status_code == 401
    # indexer token does not unlock the general upload endpoint
    r = c.post("/upload", files={"file": ("s.png", data, "image/png")},
               data={"token": "test-indexer-token"})
    assert r.status_code == 401


def test_upload_dedupe_search(monkeypatch):
    # no harness in tests: describe fails soft, row stays searchable
    monkeypatch.setattr(main, "describe_screenshot",
                        lambda p: ({"description": "a deck crash error "
                                    "dialog on screen",
                                    "tags": ["deck", "crash"],
                                    "ocr": "DocumentRun error"},
                                   None))
    c = client()
    data = png_bytes()
    r = c.post("/img", files={"file": ("shot.png", data, "image/png")},
               data={"captured_at": "2026-12-16T21:40:00-06:00",
                     "source": "folder", "app": "casu-deck",
                     "title": "la.irc"},
               headers=AUTH)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["ok"] and not out["deduped"]
    assert len(out["id"]) == 24  # longer indexer id
    assert out["url"].startswith("https://up.casuconsulto.click/img/")
    # same bytes again -> dedupe, same url
    r2 = c.post("/img", files={"file": ("shot.png", data, "image/png")},
                headers=AUTH)
    assert r2.json()["deduped"] is True
    assert r2.json()["id"] == out["id"]
    # wait for async describe
    main._shot_queue.join()
    r3 = c.get("/screenshots/search", params={"q": "deck crash"},
               headers=AUTH)
    results = r3.json()["results"]
    assert results and results[0]["id"] == out["id"]
    assert results[0]["description"].startswith("a deck crash")
    assert "deck-crash" in results[0]["url"]  # slug from description
    # sidecar carries extended fields
    sidecar = json.loads(
        (main.FILES_DIR / f"{out['id']}.meta.json").read_text())
    for key in ("captured_at", "source", "app", "title", "ocr",
                "description", "privacy", "slug", "sha256"):
        assert key in sidecar, key
    assert sidecar["privacy"] == "url"
    # served by modality route with 24-hex id
    r4 = c.get(f"/img/{out['id']}")
    assert r4.status_code == 200
    assert r4.headers["content-type"].startswith("image/")


def test_ingest_and_delete():
    c = client()
    data = png_bytes("totally different zebra", (90, 20, 20))
    r = c.post("/img", files={"file": ("z.png", data, "image/png")},
               headers=AUTH)
    fid = r.json()["id"]
    main._shot_queue.join()
    r = c.post("/screenshots/ingest",
               json={"id": fid, "ocr": "zebra crossing sign",
                     "privacy": "url"}, headers=AUTH)
    assert r.json()["result"]["ocr"] == "zebra crossing sign"
    r = c.get("/screenshots/search", params={"q": "zebra"},
              headers=AUTH)
    assert any(x["id"] == fid for x in r.json()["results"])
    r = c.delete(f"/screenshots/{fid}", headers=AUTH)
    assert r.json()["deleted"] == fid
    assert c.get(f"/img/{fid}").status_code == 404


def test_slugify_and_embed():
    assert screenshots.slugify("Deck Crash! Error: Dialog") == \
        "deck-crash-error-dialog"
    a = screenshots.embed_text("deck crash error dialog")
    b = screenshots.embed_text("crash dialog deck")
    assert screenshots._cosine(a, b) > 0.5
