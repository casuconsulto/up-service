# screenshot indexer — box-side contract for casu-deck

oz dec 16 2026 21:42 cst decisions: auto-upload everything, 343
harness describes/summarizes, public-by-url fine, core want = urls
for screenshots really easily. box side built/deployed dec 16;
deck owns windows watcher/uploader/palette.

base: `https://up.casuconsulto.click`
auth: `Authorization: Bearer <INDEXER_TOKEN>` on every call below.
the token value lives only in box files mode 600:
cloudzy `/srv/projects/up/up.env` (INDEXER_TOKEN) and
`/srv/projects/up/indexer.credential` (same value, for deck-agent
retrieval over ssh — read it there, store dpapi on the lenovo,
never chat/git/logs). revocable: rotate in up.env + restart up.

## upload (the whole point)

`POST /img` multipart/form-data:

- `file` (required): png/jpeg/webp/gif/heic, ≤10mb. png/jpeg are
  transcoded to webp q90 box-side when smaller; original not kept.
- `captured_at` iso8601 with offset (recommended)
- `source` folder|clipboard|backfill (default folder)
- `app` foreground process name, `title` window title
- `ocr` deck-side ocr text if you have it (optional; box-side
  harness vision transcribes anyway, deck ocr wins if sent)
- `privacy` default `url` (public-by-url, oz-approved)
- `sha256` optional; server computes + dedupes regardless

response 200, immediate (describe is async):

```json
{"ok": true, "deduped": false, "id": "<24 hex>",
 "url": "https://up.casuconsulto.click/img/<id>/<date-app>.webp",
 "status": "uploaded"}
```

same bytes again → `deduped: true`, same id/url, last_seen bumped.
errors: 401 bad credential, 413 >10mb, 415 non-image, 503 indexer
unconfigured. url is live the second you get it — toast/clipboard
it immediately; slug in the url tail updates to description words
once described (id part never changes, old tail keeps working).

## search / recent / get

- `GET /screenshots/search?q=<words>&limit=20` → `{ok, query,
  results: [{id,url,slug,captured_at,app,title,description,tags,
  ocr,privacy,status,score,...}]}` fts5 bm25 + vector cosine.
- `GET /screenshots/recent?limit=20` newest first, same row shape.
- `GET /screenshots/<id>` one row.
- `POST /screenshots/ingest` json `{id|sha256, ocr?, title?, app?,
  source?, captured_at?, privacy?, description?, tags?}` metadata
  update (late ocr, privacy flip).
- `DELETE /screenshots/<id>` removes file + sidecar + index row.

status flow: `uploaded` → `described` (or `describe_failed`,
retry by re-ingest/re-upload is deduped so ask box side; describe
model gemini-3.5-flash-lite via 343 harness, ~$0.0002/shot).

## notes for deck

- queue offline + retry with backoff; dedupe makes retries safe.
- clipboard source: oz didn't rule; spec slice 5, your call w/ oz.
- mcp: `screenshots_search` + `screenshots_recent` on
  mcp.casuconsulto.click/up (read-only) once casu-mcp deploy lands.
- embedding is local hashing vectors (harness has no embeddings
  route yet) — search is fts-led; re-embed later is box-side only,
  no contract change.
