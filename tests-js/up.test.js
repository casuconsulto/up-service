// bun test suite for the js port (app.js + screenshots.js).
// integration: spawns app.js on a scratch port with a mock 343 harness.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  contentDisposition, quotePy, sanitizePreservedName,
  sniffAudio, sniffImage, sniffText, sniffVideo,
} from "../app.js";
import * as shots from "../screenshots.js";

const SECRET = "test-secret";
const INDEXER = "test-indexer";

function mintToken(expOffset = 600) {
  const payload = Buffer.from(
    JSON.stringify({ exp: Math.floor(Date.now() / 1000) + expOffset }))
    .toString("base64url");
  const sig = createHmac("sha256", SECRET).update(payload)
    .digest().toString("base64url");
  return `${payload}.${sig}`;
}

// 64x48 solid red png via ffmpeg, generated once
let pngBytes, wavBytes;
let base, proc, workDir, harness, harnessCalls;

beforeAll(async () => {
  workDir = mkdtempSync(join(tmpdir(), "up-test-"));
  const gen = async (args, name) => {
    const out = join(workDir, name);
    const p = Bun.spawn(["ffmpeg", "-hide_banner", "-loglevel", "error",
      "-y", ...args, out], { stderr: "ignore" });
    if ((await p.exited) !== 0) throw new Error(`ffmpeg gen ${name} failed`);
    return readFileSync(out);
  };
  pngBytes = await gen(
    ["-f", "lavfi", "-i", "color=red:size=64x48", "-frames:v", "1"], "red.png");
  wavBytes = await gen(
    ["-f", "lavfi", "-i", "sine=frequency=440:duration=0.2"], "tone.wav");

  harnessCalls = { models: 0, chat: 0 };
  harness = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      if (url.pathname === "/v1/models") {
        harnessCalls.models++;
        return Response.json({ data: [
          { id: "cheap-text", pricing: { input_per_1m_usd: 0.01 } },
          { id: "gemini-3.5-flash-lite", pricing: { input_per_1m_usd: 0.1 } },
          { id: "big-vision", pricing: { input_per_1m_usd: 5 } },
        ] });
      }
      if (url.pathname === "/v1/chat/completions") {
        harnessCalls.chat++;
        const body = await req.json();
        const text = JSON.stringify(body.messages);
        const content = text.includes("screenshot")
          ? JSON.stringify({
              description: "a red test screenshot",
              tags: ["red", "test"], ocr: "hello ocr" })
          : "a solid red rectangle";
        return Response.json({ choices: [{ message: { content } }] });
      }
      return new Response("nope", { status: 404 });
    },
  });

  proc = Bun.spawn(["bun", "app.js"], {
    cwd: join(import.meta.dir, ".."),
    env: {
      ...process.env,
      UPLOAD_TOKEN_SECRET: SECRET,
      INDEXER_TOKEN: INDEXER,
      HARNESS_URL: `http://127.0.0.1:${harness.port}`,
      FILES_DIR: join(workDir, "files"),
      SCREENSHOT_DB: join(workDir, "screenshots.db"),
      PUBLIC_BASE: "https://up.example.test",
      PORT: "18099",
    },
    stdout: "ignore", stderr: "inherit",
  });
  base = "http://127.0.0.1:18099";
  for (let i = 0; i < 50; i++) {
    try {
      if ((await fetch(`${base}/health`)).ok) break;
    } catch { /* not up yet */ }
    await Bun.sleep(100);
  }
});

afterAll(() => {
  proc?.kill();
  harness?.stop(true);
  rmSync(workDir, { recursive: true, force: true });
});

async function upload(bytes, name, extra = {}) {
  const form = new FormData();
  form.append("file", new Blob([bytes]), name);
  form.append("token", extra.token ?? mintToken());
  for (const [k, v] of Object.entries(extra.fields || {})) form.append(k, v);
  return fetch(`${base}/upload`, { method: "POST", body: form });
}

describe("sniffing", () => {
  test("image/audio/video/text magics", () => {
    expect(sniffImage(pngBytes)).toEqual(["png", "image/png"]);
    expect(sniffAudio(wavBytes)).toEqual(["wav", "audio/wav"]);
    expect(sniffText(Buffer.from('{"a":1}')))
      .toEqual(["json", "application/json"]);
    expect(sniffText(Buffer.from("plain words")))
      .toEqual(["txt", "text/plain"]);
    expect(sniffText(Buffer.from([0x00, 0x01]))).toBeNull();
    const mp4 = readFileSync(join(import.meta.dir, "../tests/fixtures/test.mp4"));
    expect(sniffVideo(mp4)).toEqual(["mp4", "video/mp4"]);
    const audioOnly = readFileSync(
      join(import.meta.dir, "../tests/fixtures/audio-only.mp4"));
    expect(sniffVideo(audioOnly)).toBeNull();
    expect(sniffAudio(audioOnly)).toEqual(["m4a", "audio/mp4"]);
  });
  test("preserved names + disposition", () => {
    expect(sanitizePreservedName("../../etc/passwd.txt", "mp3"))
      .toBe("passwd.mp3");
    expect(sanitizePreservedName("café ♪.wav", "mp3")).toBe("café ♪.mp3");
    expect(sanitizePreservedName(".hidden", "txt")).toBe("hidden.txt");
    expect(sanitizePreservedName("...", "txt")).toBeNull();
    expect(quotePy("a b'c")).toBe("a%20b%27c");
    expect(contentDisposition("café.mp3")).toContain('filename="cafe.mp3"');
    expect(contentDisposition("café.mp3"))
      .toContain("filename*=UTF-8''caf%C3%A9.mp3");
  });
});

describe("screenshots index unit", () => {
  test("embed/slug/search roundtrip", () => {
    const dir = mkdtempSync(join(tmpdir(), "shots-unit-"));
    shots.init(join(dir, "s.db"));
    expect(shots.slugify("Hello, World! 2026")).toBe("hello-world-2026");
    expect(shots.slugify("!!!")).toBe("screenshot");
    const vec = shots.embedText("hello world");
    expect(vec.length).toBe(384);
    expect(Math.sqrt(vec.reduce((s, v) => s + v * v, 0))).toBeCloseTo(1, 6);
    shots.insert({
      id: "a".repeat(24), sha256: "s1", url: "u1", slug: "x", ext: "png",
      captured_at: "2026-12-31", description: "terminal window with code",
      ocr: "bun test passed", tags: ["terminal"],
    });
    shots.insert({
      id: "b".repeat(24), sha256: "s2", url: "u2", slug: "y", ext: "png",
      captured_at: "2026-12-30", description: "a cat photo", ocr: "",
      tags: ["cat"],
    });
    const hits = shots.search("terminal code", 10);
    expect(hits[0].id).toBe("a".repeat(24));
    expect(hits[0].tags).toEqual(["terminal"]);
    expect(shots.recent(10).length).toBe(2);
    shots.update("a".repeat(24), { description: "editor window" });
    expect(shots.get("a".repeat(24)).description).toBe("editor window");
    expect(shots.remove("b".repeat(24))).toBe(true);
    expect(shots.count()).toBe(1);
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("http surface", () => {
  test("health/root/404/405/head", async () => {
    expect(await (await fetch(`${base}/health`)).json()).toEqual({ ok: true });
    expect(await (await fetch(`${base}/`)).json())
      .toEqual({ service: "up", ok: true });
    const nf = await fetch(`${base}/nope`);
    expect(nf.status).toBe(404);
    expect(await nf.json()).toEqual({ detail: "Not Found" });
    const head = await fetch(`${base}/health`, { method: "HEAD" });
    expect(head.status).toBe(405);
    expect(head.headers.get("allow")).toBe("GET");
    const docs = await fetch(`${base}/docs`);
    expect(docs.status).toBe(200);
    const spec = await (await fetch(`${base}/openapi.json`)).json();
    expect(spec.info.title).toBe("up");
  });

  test("cors preflight + simple", async () => {
    const pre = await fetch(`${base}/upload`, {
      method: "OPTIONS",
      headers: {
        Origin: "https://casuconsulto.click",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
      },
    });
    expect(pre.status).toBe(200);
    expect(pre.headers.get("access-control-allow-origin"))
      .toBe("https://casuconsulto.click");
    expect(await pre.text()).toBe("OK");
    const bad = await fetch(`${base}/upload`, {
      method: "OPTIONS",
      headers: {
        Origin: "https://evil.example",
        "Access-Control-Request-Method": "POST",
      },
    });
    expect(bad.status).toBe(400);
    const simple = await fetch(`${base}/health`, {
      headers: { Origin: "https://hardchats.casuconsulto.click" },
    });
    expect(simple.headers.get("access-control-allow-origin"))
      .toBe("https://hardchats.casuconsulto.click");
  });

  test("upload validation + auth", async () => {
    const missing = await fetch(`${base}/upload`, { method: "POST" });
    expect(missing.status).toBe(422);
    expect((await missing.json()).detail.map((d) => d.loc[1]))
      .toEqual(["file", "token"]);
    const bad = await upload(pngBytes, "x.png", { token: "junk.junk" });
    expect(bad.status).toBe(401);
    const expired = await upload(pngBytes, "x.png",
      { token: mintToken(-10) });
    expect(expired.status).toBe(401);
    const garbage = await upload(Buffer.from([0, 1, 2, 3, 255]), "x.bin");
    expect(garbage.status).toBe(415);
    const empty = await upload(Buffer.alloc(0), "x.txt");
    expect(empty.status).toBe(400);
  });

  test("image upload, serve, sidecar, range, etag", async () => {
    const before = harnessCalls.chat;
    const resp = await upload(pngBytes, "red.png");
    expect(resp.status).toBe(200);
    const out = await resp.json();
    expect(out.ok).toBe(true);
    expect(out.description).toBeNull();
    expect(out.url).toBe(`https://up.example.test/img/${out.id}`);
    expect(harnessCalls.chat).toBe(before); // describe off by default

    const served = await fetch(`${base}/img/${out.id}`);
    expect(served.status).toBe(200);
    expect(served.headers.get("content-type")).toBe("image/png");
    expect(served.headers.get("cache-control"))
      .toBe("public, max-age=31536000, immutable");
    expect(Buffer.from(await served.arrayBuffer()).equals(pngBytes)).toBe(true);
    const etag = served.headers.get("etag");
    expect(etag).toMatch(/^"[0-9a-f]{32}"$/);

    const ranged = await fetch(`${base}/img/${out.id}`,
      { headers: { Range: "bytes=0-9" } });
    expect(ranged.status).toBe(206);
    expect(ranged.headers.get("content-range"))
      .toBe(`bytes 0-9/${pngBytes.length}`);
    expect((await ranged.arrayBuffer()).byteLength).toBe(10);

    const cond = await fetch(`${base}/img/${out.id}`,
      { headers: { "If-None-Match": etag } });
    expect(cond.status).toBe(304);

    const sidecar = await (await fetch(`${base}/${out.id}.json`)).json();
    expect(sidecar.kind).toBe("image");
    expect(sidecar.original_name).toBe("red.png");
    const legacy = await fetch(`${base}/${out.id}.png`);
    expect(legacy.status).toBe(200);
    const wrongModality = await fetch(`${base}/audio/${out.id}`);
    expect(wrongModality.status).toBe(404);
  });

  test("describe=1 goes through the harness", async () => {
    const resp = await upload(pngBytes, "red.png",
      { fields: { describe: "1" } });
    const out = await resp.json();
    expect(out.description).toBe("a solid red rectangle");
    expect(out.describe_error).toBeNull();
  });

  test("audio transcodes to mp3, preserve_name shapes url", async () => {
    const resp = await upload(wavBytes, "café tone.wav",
      { fields: { preserve_name: "1" } });
    const out = await resp.json();
    expect(out.content_type).toBe("audio/mpeg");
    expect(out.filename).toBe("café tone.mp3");
    expect(out.url).toContain(`/audio/${out.id}/`);
    const sidecar = await (await fetch(`${base}/${out.id}.json`)).json();
    expect(sidecar.transcoded_from).toBe("wav");
    const served = await fetch(`${base}/audio/${out.id}/whatever.mp3`);
    expect(served.status).toBe(200);
    expect(served.headers.get("content-disposition"))
      .toContain("filename*=UTF-8''caf%C3%A9%20tone.mp3");
  });

  test("text + json live under /txt", async () => {
    const txt = await (await upload(Buffer.from("hello words"), "a.txt")).json();
    expect(txt.url).toContain("/txt/");
    expect(await (await fetch(`${base}/txt/${txt.id}`)).text())
      .toBe("hello words");
    const js = await (await upload(Buffer.from('{"k": 1}'), "a.json")).json();
    expect(js.content_type).toBe("application/json");
    expect(await (await fetch(`${base}/txt/${js.id}`)).text()).toBe('{"k": 1}');
    // sidecar still reachable beside a json upload
    const sidecar = await (await fetch(`${base}/${js.id}.json`)).json();
    expect(sidecar.kind).toBe("text");
  });

  test("video fixture + audio-only mp4", async () => {
    const mp4 = readFileSync(join(import.meta.dir, "../tests/fixtures/test.mp4"));
    const out = await (await upload(mp4, "clip.mp4")).json();
    expect(out.url).toContain("/vid/");
    const audioOnly = readFileSync(
      join(import.meta.dir, "../tests/fixtures/audio-only.mp4"));
    const aout = await (await upload(audioOnly, "voice.m4a")).json();
    expect(aout.url).toContain("/audio/");
    expect(aout.content_type).toBe("audio/mpeg"); // transcoded
  });
});

describe("screenshot indexer", () => {
  const auth = { Authorization: `Bearer ${INDEXER}` };

  test("auth gates", async () => {
    expect((await fetch(`${base}/screenshots/recent`)).status).toBe(401);
    expect((await fetch(`${base}/screenshots/search?limit=abc`)).status)
      .toBe(422);
    const form = new FormData();
    form.append("file", new Blob([pngBytes]), "shot.png");
    expect((await fetch(`${base}/img`, { method: "POST", body: form })).status)
      .toBe(401);
  });

  test("upload -> describe worker -> search/ingest/delete", async () => {
    const form = new FormData();
    form.append("file", new Blob([pngBytes]), "shot.png");
    form.append("app", "terminal");
    form.append("captured_at", "2026-12-31T10:00:00Z");
    const resp = await fetch(`${base}/img`,
      { method: "POST", body: form, headers: auth });
    expect(resp.status).toBe(200);
    const out = await resp.json();
    expect(out.deduped).toBe(false);
    expect(out.id.length).toBe(24);

    // dedupe by sha256
    const form2 = new FormData();
    form2.append("file", new Blob([pngBytes]), "shot.png");
    const dup = await (await fetch(`${base}/img`,
      { method: "POST", body: form2, headers: auth })).json();
    expect(dup.deduped).toBe(true);
    expect(dup.id).toBe(out.id);

    // worker describes async via mock harness
    let row;
    for (let i = 0; i < 50; i++) {
      row = (await (await fetch(`${base}/screenshots/${out.id}`,
        { headers: auth })).json()).result;
      if (row.status === "described") break;
      await Bun.sleep(100);
    }
    expect(row.status).toBe("described");
    expect(row.description).toBe("a red test screenshot");
    expect(row.tags).toEqual(["red", "test"]);
    expect(row.ocr).toBe("hello ocr");
    expect(row.width).toBe(64);
    expect(row.height).toBe(48);

    const search = await (await fetch(
      `${base}/screenshots/search?q=red+screenshot`, { headers: auth })).json();
    expect(search.results[0].id).toBe(out.id);
    const recent = await (await fetch(`${base}/screenshots/recent`,
      { headers: auth })).json();
    expect(recent.results.length).toBe(1);

    const ingest = await (await fetch(`${base}/screenshots/ingest`, {
      method: "POST", headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ id: out.id, title: "renamed" }),
    })).json();
    expect(ingest.result.title).toBe("renamed");

    const served = await fetch(`${base}/img/${out.id}`);
    expect(served.status).toBe(200);

    const del = await fetch(`${base}/screenshots/${out.id}`,
      { method: "DELETE", headers: auth });
    expect((await del.json()).deleted).toBe(out.id);
    expect((await fetch(`${base}/img/${out.id}`)).status).toBe(404);
  });

  test("indexer rejects non-images", async () => {
    const form = new FormData();
    form.append("file", new Blob([Buffer.from("not an image")]), "x.txt");
    const resp = await fetch(`${base}/img`,
      { method: "POST", body: form, headers: auth });
    expect(resp.status).toBe(415);
  });
});
