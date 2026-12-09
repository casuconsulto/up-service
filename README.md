# up

a small generic upload service (images + audio + text + json).
runs on the cloudzy box behind caddy at https://up.casuconsulto.click
(no port in the url — caddy holds 443, the service listens on
127.0.0.1:8005).

## shape

- `POST /upload` — multipart `{file, token}`. the token is a short-lived
  HMAC-SHA256 token minted by the bouncer api (`GET /api/bouncer/upload-token`,
  ui-session verified); the shared secret is `UPLOAD_TOKEN_SECRET` in
  `up.env` (600, oz-owned) and in the vercel project env. payload is
  compact json `{"exp": <unix>}` (+600s), base64url, signature over the
  payload. bad/expired -> 401.
- images (jpeg, png, webp, gif, heic), audio (mp3, wav, flac, ogg,
  m4a, opus), text (utf-8, no control chars) and json (valid json) —
  magic-byte / content sniffed, never the user filename. images max
  10mb, audio max 50mb, text/json max 5mb -> 413; anything else -> 415.
- stored as-is at `files/<16-hex-id>.<ext>` with a `<id>.meta.json`
  sidecar `{id, kind, description, describe_error, original_name,
  content_type, size, uploaded_at}`. the stored original is never
  modified. the sidecar is `.meta.json` because a json upload is
  itself stored as `<id>.json` — a `<id>.json` sidecar would overwrite
  it (caught by the test suite dec 9). older sidecars at `<id>.json`
  are still read.
- audio, text and json get no description step — the harness is never
  called for them, and the sidecar carries `description: null` +
  `describe_error: null`.
- for images, the 343 harness (localhost:8085) describes it in one
  sentence. the model is negotiated at runtime from `GET /v1/models`:
  vision-capable families (gemini flash, gemma, anything with "vision"
  in the id), cheapest input cost first, up to 3 candidates; a describe
  failure never fails the upload — `description` comes back null with
  a `describe_error` note instead. a downscaled jpeg copy is made in
  memory for the call only (longest side 1568px, quality 85).
- serving is one path per modality, no extension in the url:
  `GET /img/<id>`, `/audio/<id>`, `/txt/<id>` (cache 1y, nosniff).
  json is text — a json file lives under `/txt/`, served as
  `application/json`. the old `GET /<id>.<ext>` shape still works.
  `GET /<id>.json` serves the sidecar. `GET /health` -> `{"ok": true}`.
- CORS: only `https://casuconsulto.click` may read responses (the ui
  posts here cross-origin). a multipart post is safelisted so the file
  would land without this, but the browser would refuse the page the
  response — the header is what makes the ui upload flow work.

## run

- venv: `/srv/projects/up/venv` (fastapi, uvicorn, pillow, pillow-heif).
- systemd: `up.service` (user oz, `127.0.0.1:8005`, env file `up.env`).
- caddy: site `up.casuconsulto.click` reverse-proxies to
  `127.0.0.1:8005`. sshd used to hold port 443 on this box, so caddy
  took :8443 until dec 9, 2026, when sshd was moved to 22-only and
  caddy took 443 — the public urls carry no port now.
- test: `UPLOAD_TOKEN_SECRET=$(grep ^UPLOAD_TOKEN_SECRET= up.env | cut -d= -f2) python3 test_upload.py [base-url]` (defaults to http://127.0.0.1:8005).

## repo

local-only git in /srv/projects/up. not pushed to github (oz's call, later).
