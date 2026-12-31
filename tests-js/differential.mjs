#!/usr/bin/env bun
// differential parity: python main.py (uvicorn) vs js app.js (bun),
// same env, shared mock harness. status + normalized body + header
// subset must match. ids/timestamps/scores normalized; binary bodies
// compared by length; docs/openapi by status+headers only (schema
// detail differs deliberately).
// usage: PY_UVICORN=/path/to/venv/bin/uvicorn bun tests-js/differential.mjs
import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const REPO = join(import.meta.dir, "..");
const SECRET = "diff-secret", INDEXER = "diff-indexer";
const work = mkdtempSync(join(tmpdir(), "up-diff-"));

const harness = Bun.serve({
  hostname: "127.0.0.1", port: 0,
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/v1/models")
      return Response.json({ data: [
        { id: "gemini-3.5-flash-lite", pricing: { input_per_1m_usd: 0.1 } }] });
    if (url.pathname === "/v1/chat/completions") {
      const body = await req.json();
      const content = JSON.stringify(body.messages).includes("screenshot")
        ? JSON.stringify({ description: "a red test screenshot",
            tags: ["red", "test"], ocr: "hello ocr" })
        : "a solid red rectangle";
      return Response.json({ choices: [{ message: { content } }] });
    }
    return new Response("nope", { status: 404 });
  },
});

const envFor = (name, port) => ({
  ...process.env,
  UPLOAD_TOKEN_SECRET: SECRET, INDEXER_TOKEN: INDEXER,
  HARNESS_URL: `http://127.0.0.1:${harness.port}`,
  FILES_DIR: join(work, name, "files"),
  SCREENSHOT_DB: join(work, name, "screenshots.db"),
  PUBLIC_BASE: "https://up.example.test",
  PORT: String(port),
});
const py = Bun.spawn(
  [process.env.PY_UVICORN || "/tmp/up-venv/bin/uvicorn", "main:app",
   "--host", "127.0.0.1", "--port", "18101"],
  { cwd: REPO, env: envFor("py", 18101), stdout: "ignore", stderr: "inherit" });
const js = Bun.spawn(["bun", "app.js"],
  { cwd: REPO, env: envFor("js", 18102), stdout: "ignore", stderr: "inherit" });
const bases = { py: "http://127.0.0.1:18101", js: "http://127.0.0.1:18102" };
for (const b of Object.values(bases)) {
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch(`${b}/health`)).ok) break; } catch { /* wait */ }
    await Bun.sleep(100);
  }
}

function mint(expOff = 600) {
  const p = Buffer.from(JSON.stringify(
    { exp: Math.floor(Date.now() / 1000) + expOff })).toString("base64url");
  return p + "." + createHmac("sha256", SECRET).update(p)
    .digest().toString("base64url");
}
async function gen(args, name) {
  const out = join(work, name);
  const p = Bun.spawn(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
    ...args, out], { stderr: "ignore" });
  await p.exited;
  return readFileSync(out);
}
const png = await gen(["-f", "lavfi", "-i", "color=red:size=64x48",
  "-frames:v", "1"], "red.png");
const wav = await gen(["-f", "lavfi", "-i", "sine=frequency=440:duration=0.2"],
  "tone.wav");
const mp4 = readFileSync(join(REPO, "tests/fixtures/test.mp4"));
const audioOnly = readFileSync(join(REPO, "tests/fixtures/audio-only.mp4"));

let diffs = 0, cases = 0;
const normalize = (t) => t
  .replace(/boundary=[0-9a-f]+/g, "boundary=B")
  .replace(/[0-9a-f]{24}/g, "ID24")
  .replace(/[0-9a-f]{16}/g, "ID16")
  .replace(/"(uploaded_at|last_seen|captured_at)":\s*"[^"]*"/g, '"$1":"TS"')
  .replace(/"score":\s*[0-9.]+/g, '"score":S');
const HEADER_KEYS = ["content-type", "cache-control", "content-disposition",
  "x-content-type-options", "allow", "access-control-allow-origin",
  "access-control-allow-methods", "access-control-allow-headers",
  "access-control-max-age", "content-range", "accept-ranges", "vary",
  "location"];

async function both(label, makeReq, opts = {}) {
  cases++;
  const results = {};
  for (const [name, base] of Object.entries(bases)) {
    const resp = await makeReq(base, name);
    const body = Buffer.from(await resp.arrayBuffer());
    const headers = {};
    for (const k of HEADER_KEYS) {
      const v = resp.headers.get(k);
      if (v !== null) headers[k] = normalize(v).replace(base, "BASE");
    }
    results[name] = { status: resp.status, headers,
      body: opts.statusOnly ? "<status only>"
        : opts.binary ? `<${body.length} bytes>`
        : normalize(body.toString()), raw: body };
  }
  const strip = (r) => JSON.stringify(r, (k, v) => k === "raw" ? undefined : v);
  if (strip(results.py) !== strip(results.js)) {
    diffs++;
    console.log(`DIFF ${label}\n  py: ${strip(results.py).slice(0, 500)}` +
      `\n  js: ${strip(results.js).slice(0, 500)}`);
  } else {
    console.log(`ok   ${label} (${results.py.status})`);
  }
  return results;
}
const uploadReq = (bytes, name, fields = {}, token = mint()) => (base) => {
  const form = new FormData();
  form.append("file", new Blob([bytes]), name);
  form.append("token", token);
  for (const [k, v] of Object.entries(fields)) form.append(k, v);
  return fetch(`${base}/upload`, { method: "POST", body: form });
};
const auth = { Authorization: `Bearer ${INDEXER}` };
const ids = {};
async function bothUpload(label, bytes, name, fields = {}) {
  const r = await both(label, uploadReq(bytes, name, fields));
  for (const side of ["py", "js"]) {
    try { ids[`${label}:${side}`] = JSON.parse(r[side].raw.toString()).id; }
    catch { /* no id */ }
  }
}
const withId = (label, fn) => (base, side) => fn(base, ids[`${label}:${side}`]);
const noRedirect = { redirect: "manual" };

await both("health", (b) => fetch(`${b}/health`));
await both("root", (b) => fetch(`${b}/`));
await both("404 unknown", (b) => fetch(`${b}/nope`));
await both("404 nested", (b) => fetch(`${b}/a/b/c`));
await both("405 post health", (b) => fetch(`${b}/health`, { method: "POST" }));
await both("405 head health", (b) => fetch(`${b}/health`, { method: "HEAD" }));
await both("405 options health", (b) =>
  fetch(`${b}/health`, { method: "OPTIONS" }));
await both("trailing slash redirect", (b) =>
  fetch(`${b}/health/`, noRedirect));
await both("docs status", (b) => fetch(`${b}/docs`), { statusOnly: true });
await both("openapi status", (b) => fetch(`${b}/openapi.json`),
  { statusOnly: true });
await both("upload missing", (b) => fetch(`${b}/upload`, { method: "POST" }));
await both("upload bad token", uploadReq(png, "x.png", {}, "junk.junk"));
await both("upload expired", uploadReq(png, "x.png", {}, mint(-5)));
await both("upload garbage", uploadReq(Buffer.from([0, 1, 2, 255]), "x.bin"));
await both("upload empty", uploadReq(Buffer.alloc(0), "x.txt"));
await bothUpload("png", png, "red.png");
await bothUpload("png describe", png, "red.png", { describe: "1" });
await bothUpload("txt", Buffer.from("hello words\n"), "a.txt");
await bothUpload("json", Buffer.from('{"k": 1}'), "a.json");
await bothUpload("wav preserve", wav, "café tone.wav", { preserve_name: "1" });
await bothUpload("mp4", mp4, "clip.mp4");
await bothUpload("audio-only mp4", audioOnly, "voice.m4a");
await both("serve img", withId("png", (b, id) => fetch(`${b}/img/${id}`)),
  { binary: true });
await both("serve img named", withId("png",
  (b, id) => fetch(`${b}/img/${id}/anything.png`)), { binary: true });
await both("serve wrong modality", withId("png",
  (b, id) => fetch(`${b}/audio/${id}`)));
await both("serve sidecar", withId("png", (b, id) => fetch(`${b}/${id}.json`)));
await both("serve legacy ext", withId("png",
  (b, id) => fetch(`${b}/${id}.png`)), { binary: true });
await both("serve legacy wrong ext", withId("png",
  (b, id) => fetch(`${b}/${id}.jpg`)));
await both("serve txt", withId("txt", (b, id) => fetch(`${b}/txt/${id}`)));
await both("serve json via txt", withId("json",
  (b, id) => fetch(`${b}/txt/${id}`)));
await both("serve json sidecar", withId("json",
  (b, id) => fetch(`${b}/${id}.json`)));
await both("range", withId("png", (b, id) => fetch(`${b}/img/${id}`,
  { headers: { Range: "bytes=0-9" } })), { binary: true });
await both("range suffix", withId("png", (b, id) => fetch(`${b}/img/${id}`,
  { headers: { Range: "bytes=-10" } })), { binary: true });
await both("range unsatisfiable", withId("png", (b, id) =>
  fetch(`${b}/img/${id}`, { headers: { Range: "bytes=999999-" } })));
await both("range multi", withId("png", (b, id) => fetch(`${b}/img/${id}`,
  { headers: { Range: "bytes=0-3,8-11" } })), { binary: true });
await both("serve unknown id", (b) => fetch(`${b}/img/${"0".repeat(16)}`));
await both("serve bad id", (b) => fetch(`${b}/img/zzz`));
await both("cors preflight", (b) => fetch(`${b}/upload`, {
  method: "OPTIONS",
  headers: { Origin: "https://casuconsulto.click",
    "Access-Control-Request-Method": "POST",
    "Access-Control-Request-Headers": "content-type" } }));
await both("cors preflight bad origin", (b) => fetch(`${b}/upload`, {
  method: "OPTIONS",
  headers: { Origin: "https://evil.example",
    "Access-Control-Request-Method": "POST" } }));
await both("cors preflight bad method", (b) => fetch(`${b}/upload`, {
  method: "OPTIONS",
  headers: { Origin: "https://casuconsulto.click",
    "Access-Control-Request-Method": "DELETE" } }));
await both("cors simple allowed", (b) => fetch(`${b}/health`,
  { headers: { Origin: "https://casuconsulto.click" } }));
await both("cors simple denied", (b) => fetch(`${b}/health`,
  { headers: { Origin: "https://evil.example" } }));
await both("indexer unauth recent", (b) => fetch(`${b}/screenshots/recent`));
await both("indexer bad limit", (b) =>
  fetch(`${b}/screenshots/search?limit=abc`, { headers: auth }));
await both("indexer recent empty", (b) =>
  fetch(`${b}/screenshots/recent`, { headers: auth }));
const shotReq = (base) => {
  const form = new FormData();
  form.append("file", new Blob([png]), "shot.png");
  form.append("app", "terminal");
  form.append("captured_at", "2026-12-31T10:00:00Z");
  return fetch(`${base}/img`, { method: "POST", body: form, headers: auth });
};
const shot = await both("indexer upload png", shotReq);
for (const side of ["py", "js"])
  ids[`shot:${side}`] = JSON.parse(shot[side].raw.toString()).id;
await Bun.sleep(3000); // describe worker both sides
await both("indexer dedupe", shotReq);
await both("indexer get described", withId("shot",
  (b, id) => fetch(`${b}/screenshots/${id}`, { headers: auth })));
await both("indexer search", (b) =>
  fetch(`${b}/screenshots/search?q=red+screenshot`, { headers: auth }));
await both("indexer recent", (b) =>
  fetch(`${b}/screenshots/recent`, { headers: auth }));
await both("indexer ingest", withId("shot", (b, id) =>
  fetch(`${b}/screenshots/ingest`, {
    method: "POST", headers: { ...auth, "Content-Type": "application/json" },
    body: JSON.stringify({ id, title: "renamed", tags: ["x"] }) })));
await both("indexer ingest missing", (b) =>
  fetch(`${b}/screenshots/ingest`, {
    method: "POST", headers: { ...auth, "Content-Type": "application/json" },
    body: JSON.stringify({ id: "nope" }) }));
await both("indexer non-image", (b) => {
  const form = new FormData();
  form.append("file", new Blob([Buffer.from("words")]), "x.txt");
  return fetch(`${b}/img`, { method: "POST", body: form, headers: auth });
});
await both("indexer delete", withId("shot", (b, id) =>
  fetch(`${b}/screenshots/${id}`, { method: "DELETE", headers: auth })));
await both("indexer get after delete", withId("shot",
  (b, id) => fetch(`${b}/screenshots/${id}`, { headers: auth })));

console.log(`\n${cases} cases, ${diffs} diffs`);
py.kill(); js.kill(); harness.stop(true);
process.exit(diffs ? 1 : 0);
