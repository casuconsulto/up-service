#!/usr/bin/env bun
// up — a small generic upload service (images + audio + video + text + json).
// javascript/bun port of main.py (oz 2026-12-31 python -> js estate-wide,
// prod-direct, python kept on box as rollback). behavior parity with the
// fastapi original is the spec: routes, sniffing, caps, token format,
// sidecars, screenshot indexer, cors, range/etag file serving.
//
// runs on the ec2 box behind caddy at https://up.casuconsulto.click
// (service listens on 127.0.0.1:8045; ec2 :8005 is tasks). the bouncer ui
// (hardchats) mints a short-lived upload token (session-verified) and
// posts the file here directly.
//
// flow: POST /upload {file, token, describe?, preserve_name?} -> stored at
// FILES_DIR/<random-id>.<ext> with a <id>.meta.json sidecar -> images are
// described by the 343 harness in one sentence ONLY when describe=1.
// audio is transcoded to mp3 on the way in (ffmpeg, unless already mp3 or
// the transcode fails). serving: /img/<id> /audio/<id> /vid/<id> /txt/<id>
// (json is text, lives under /txt/), old /<id>.<ext> shape still works,
// sidecar at /<id>.json.
//
// token format (shared with the minting endpoint):
//   <payload_b64url>.<sig_b64url>
//   payload = compact json {"exp": <unix seconds>}
//   sig = HMAC-SHA256(UPLOAD_TOKEN_SECRET, payload_b64url), base64url.
// the secret lives in up.env (600). never print it, never log it.
//
// image decode/resize/convert (pillow in the python) is ffmpeg here:
// same binary the audio transcode already shells out to, no native deps.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
  existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync,
  statSync, unlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import * as shots from "./screenshots.js";
import { nowIso, pyJsonDumps } from "./screenshots.js";

const SECRET = process.env.UPLOAD_TOKEN_SECRET || "";
const HARNESS_URL = process.env.HARNESS_URL || "http://127.0.0.1:8085";
const FILES_DIR = process.env.FILES_DIR || "/srv/projects/up/files";
const MAX_BYTES = parseInt(process.env.MAX_BYTES || "10485760", 10);
const MAX_AUDIO_BYTES = parseInt(process.env.MAX_AUDIO_BYTES || "52428800", 10);
const MAX_VIDEO_BYTES = parseInt(process.env.MAX_VIDEO_BYTES || "104857600", 10);
const MAX_TEXT_BYTES = parseInt(process.env.MAX_TEXT_BYTES || "5242880", 10);
const PUBLIC_BASE = process.env.PUBLIC_BASE || "https://up.casuconsulto.click";
const PORT = parseInt(process.env.PORT || "8045", 10);
// screenshot indexer: scoped bearer, POST /img only (+ search/recent/
// ingest/delete under /screenshots/). revocable by rotating
// INDEXER_TOKEN in up.env + restart. never logged.
const INDEXER_TOKEN = process.env.INDEXER_TOKEN || "";
const SCREENSHOT_VISION_MODEL =
  process.env.SCREENSHOT_VISION_MODEL || "gemini-3.5-flash-lite";
const SCREENSHOT_DB = process.env.SCREENSHOT_DB ||
  join(FILES_DIR, "..", "screenshots.db");

// one public path per modality — the url the upload response returns.
const MODALITY_PATH = { image: "img", audio: "audio", video: "vid", text: "txt" };

const CORS_ORIGINS = [
  "https://casuconsulto.click",
  "https://hardchats.casuconsulto.click",
  "https://hardchats.preview.casuconsulto.click",
];

// ------------------------------------------------------------------ tokens --
function b64url(buf) {
  return Buffer.from(buf).toString("base64url");
}

export function verifyToken(token) {
  try {
    const dot = token.indexOf(".");
    if (dot < 0) return false;
    const payloadB64 = token.slice(0, dot);
    const sigB64 = token.slice(dot + 1);
    const want = b64url(
      createHmac("sha256", SECRET).update(payloadB64).digest());
    const a = Buffer.from(sigB64), b = Buffer.from(want);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return false;
    const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString());
    return Math.trunc(payload.exp) > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

// ------------------------------------------------------------------- types --
// magic-byte sniffing; the extension comes from the validated type, never
// from the user-supplied filename.
const eq = (data, off, bytes) =>
  bytes.every((b, i) => data[off + i] === b);
const ascii = (s) => [...s].map((c) => c.charCodeAt(0));
const sliceEq = (data, off, s) => eq(data, off, ascii(s));

export function sniffImage(data) {
  if (eq(data, 0, [0xff, 0xd8, 0xff])) return ["jpg", "image/jpeg"];
  if (eq(data, 0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
    return ["png", "image/png"];
  if (sliceEq(data, 0, "RIFF") && sliceEq(data, 8, "WEBP"))
    return ["webp", "image/webp"];
  if (sliceEq(data, 0, "GIF87a") || sliceEq(data, 0, "GIF89a"))
    return ["gif", "image/gif"];
  if (sliceEq(data, 4, "ftyp") &&
      ["heic", "heix", "hevc", "hevx", "mif1", "msf1", "heif"]
        .some((b) => sliceEq(data, 8, b)))
    return ["heic", "image/heic"];
  return null;
}

function* boxChildren(data, start, end) {
  let off = start;
  while (off + 8 <= end) {
    let size = data.readUInt32BE(off);
    const typ = data.toString("latin1", off + 4, off + 8);
    let header = 8;
    if (size === 1) {
      if (off + 16 > end) break;
      size = Number(data.readBigUInt64BE(off + 8));
      header = 16;
    } else if (size === 0) {
      size = end - off;
    }
    if (size < header || off + size > end) break;
    yield [typ, off + header, off + size];
    off += size;
  }
}

function mp4VideoTrack(data) {
  for (const [typ, s, e] of boxChildren(data, 0, data.length)) {
    if (typ !== "moov") continue;
    for (const [typ2, s2, e2] of boxChildren(data, s, e)) {
      if (typ2 !== "trak") continue;
      for (const [typ3, s3, e3] of boxChildren(data, s2, e2)) {
        if (typ3 !== "mdia") continue;
        for (const [typ4, s4, e4] of boxChildren(data, s3, e3)) {
          if (typ4 === "hdlr" && e4 - s4 >= 12 &&
              data.toString("latin1", s4 + 8, s4 + 12) === "vide")
            return true;
        }
      }
    }
    return false;
  }
  return null;
}

export function sniffVideo(data) {
  if (eq(data, 0, [0x1a, 0x45, 0xdf, 0xa3]) && data.length >= 64) {
    const head = data.toString("latin1", 0, 64);
    if (head.includes("webm")) return ["webm", "video/webm"];
    if (head.includes("matroska")) return ["mkv", "video/x-matroska"];
  }
  if (data.length >= 12 && sliceEq(data, 4, "ftyp")) {
    const brand = data.toString("latin1", 8, 12);
    if (brand === "qt  ") return ["mov", "video/quicktime"];
    if (["M4V ", "avc1", "3gp4", "3gp5", "3gp6", "3gpp"].includes(brand))
      return ["mp4", "video/mp4"];
    if (["isom", "iso2", "iso3", "iso4", "iso5", "iso6",
         "mp41", "mp42", "dash"].includes(brand)) {
      if (mp4VideoTrack(data) !== false) return ["mp4", "video/mp4"];
    }
  }
  return null;
}

export function sniffAudio(data) {
  if (sliceEq(data, 0, "ID3")) return ["mp3", "audio/mpeg"];
  if (data.length >= 2 && data[0] === 0xff &&
      [0xfb, 0xf3, 0xf2].includes(data[1])) return ["mp3", "audio/mpeg"];
  if (data.length >= 2 && data[0] === 0xff &&
      [0xf1, 0xf9].includes(data[1])) return ["aac", "audio/aac"];
  if (sliceEq(data, 0, "RIFF") && sliceEq(data, 8, "WAVE"))
    return ["wav", "audio/wav"];
  if (sliceEq(data, 0, "fLaC")) return ["flac", "audio/flac"];
  if (sliceEq(data, 0, "OggS")) {
    if (sliceEq(data, 28, "OpusHead")) return ["opus", "audio/opus"];
    return ["ogg", "audio/ogg"];
  }
  if (sliceEq(data, 0, "caff")) return ["caf", "audio/x-caf"];
  if (sliceEq(data, 0, "FORM") &&
      (sliceEq(data, 8, "AIFF") || sliceEq(data, 8, "AIFC")))
    return ["aiff", "audio/aiff"];
  if (sliceEq(data, 0, "#!AMR\n") || sliceEq(data, 0, "#!AMR-WB\n"))
    return ["amr", "audio/amr"];
  if (eq(data, 0, [...Buffer.from("3026b2758e66cf11a6d900aa0062ce6c", "hex")]))
    return ["wma", "audio/x-ms-wma"];
  if (sliceEq(data, 4, "ftyp") &&
      ["M4A ", "M4B ", "M4P ", "isom", "iso2", "iso3",
       "mp41", "mp42", "dash"].some((b) => sliceEq(data, 8, b))) {
    const brand = data.toString("latin1", 8, 12);
    if (["M4A ", "M4B ", "M4P "].includes(brand) ||
        mp4VideoTrack(data) === false)
      return ["m4a", "audio/mp4"];
  }
  return null;
}

export function sniffText(data) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(data);
  } catch {
    return null;
  }
  if (text.includes("\x00")) return null;
  const stripped = text.trim();
  if (stripped) {
    try {
      JSON.parse(stripped);
      return ["json", "application/json"];
    } catch {
      // python json.loads also accepts NaN/Infinity/-Infinity
      if (["NaN", "Infinity", "-Infinity"].includes(stripped))
        return ["json", "application/json"];
    }
  }
  for (const ch of text) {
    const c = ch.codePointAt(0);
    if (c < 32 && ch !== "\t" && ch !== "\n" && ch !== "\r") return null;
  }
  return ["txt", "text/plain"];
}

// ----------------------------------------------------------------- harness --
async function harnessJson(method, path, body = null, timeoutMs = 90000) {
  const resp = await fetch(HARNESS_URL.replace(/\/$/, "") + path, {
    method,
    headers: body !== null ? { "Content-Type": "application/json" } : {},
    body: body !== null ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!resp.ok) throw new Error(`harness ${resp.status}`);
  return resp.json();
}

const REFUSAL_MARKERS = [
  "cannot see", "can't see", "cannot view", "can't view",
  "no image", "not provided", "provide the image",
  "unable to see", "unable to view", "i don't see",
  "don't have access", "cannot access", "no image has been",
];

const VISION_PATTERNS = [/gemini.*flash|flash.*gemini/i, /gemma/i, /vision/i];

async function visionCandidates() {
  let models;
  try {
    models = (await harnessJson("GET", "/v1/models", null, 15000)).data || [];
  } catch {
    return [];
  }
  const cands = [];
  for (const m of models) {
    const mid = String(m.id || "");
    if (!VISION_PATTERNS.some((p) => p.test(mid))) continue;
    const cost = (m.pricing || {}).input_per_1m_usd;
    cands.push([cost == null ? Infinity : Number(cost), mid]);
  }
  cands.sort((a, b) => a[0] - b[0] || (a[1] < b[1] ? -1 : 1));
  return cands.map(([, mid]) => mid);
}

// ------------------------------------------------------------------ ffmpeg --
async function runFfmpeg(args, timeoutMs) {
  const proc = Bun.spawn(["ffmpeg", ...args], {
    stdout: "ignore", stderr: "ignore",
  });
  const timer = setTimeout(() => proc.kill(), timeoutMs);
  const code = await proc.exited;
  clearTimeout(timer);
  return code;
}

export async function transcodeToMp3(data, ext) {
  if (!Bun.which("ffmpeg")) return null;
  const td = mkdtempSync(join(tmpdir(), "up-"));
  try {
    const src = join(td, `in.${ext}`);
    const dst = join(td, "out.mp3");
    writeFileSync(src, data);
    const code = await runFfmpeg(
      ["-hide_banner", "-loglevel", "error", "-y",
       "-i", src, "-vn", "-c:a", "libmp3lame", "-q:a", "2", dst], 120000);
    if (code !== 0) return null;
    return readFileSync(dst);
  } catch {
    return null;
  } finally {
    rmSync(td, { recursive: true, force: true });
  }
}

// downscaled jpeg copy for a vision call: longest side 1568, q85-ish.
// the stored original is never touched.
async function imagePrepJpeg(storedPath) {
  const td = mkdtempSync(join(tmpdir(), "up-"));
  try {
    const dst = join(td, "prep.jpg");
    const code = await runFfmpeg(
      ["-hide_banner", "-loglevel", "error", "-y", "-i", storedPath,
       "-frames:v", "1",
       "-vf", "scale='min(1568,iw)':'min(1568,ih)':force_original_aspect_ratio=decrease,format=rgb24",
       "-q:v", "4", dst], 60000);
    if (code !== 0) throw new Error("ffmpeg image prep failed");
    return readFileSync(dst);
  } finally {
    rmSync(td, { recursive: true, force: true });
  }
}

async function imageDimensions(data, ext) {
  const td = mkdtempSync(join(tmpdir(), "up-"));
  try {
    const src = join(td, `in.${ext}`);
    writeFileSync(src, data);
    const proc = Bun.spawn(
      ["ffprobe", "-v", "error", "-select_streams", "v:0",
       "-show_entries", "stream=width,height", "-of", "json", src],
      { stdout: "pipe", stderr: "ignore" });
    const out = await new Response(proc.stdout).text();
    if ((await proc.exited) !== 0) return null;
    const stream = (JSON.parse(out).streams || [])[0];
    if (!stream || !stream.width || !stream.height) return null;
    return [stream.width, stream.height];
  } catch {
    return null;
  } finally {
    rmSync(td, { recursive: true, force: true });
  }
}

// png/jpg -> webp q90 when smaller (indexer uploads, box disk).
async function toWebpIfSmaller(data, ext) {
  const td = mkdtempSync(join(tmpdir(), "up-"));
  try {
    const src = join(td, `in.${ext}`);
    const dst = join(td, "out.webp");
    writeFileSync(src, data);
    const code = await runFfmpeg(
      ["-hide_banner", "-loglevel", "error", "-y", "-i", src,
       "-frames:v", "1", "-vf", "format=rgb24",
       "-c:v", "libwebp", "-quality", "90", dst], 60000);
    if (code !== 0) return null;
    const out = readFileSync(dst);
    return out.length < data.length ? out : null;
  } catch {
    return null;
  } finally {
    rmSync(td, { recursive: true, force: true });
  }
}

async function describeImage(storedPath) {
  let dataUrl;
  try {
    const jpeg = await imagePrepJpeg(storedPath);
    dataUrl = "data:image/jpeg;base64," + jpeg.toString("base64");
  } catch (e) {
    return [null, `image prep failed: ${e.message}`];
  }
  const candidates = await visionCandidates();
  if (candidates.length === 0)
    return [null, "no vision-capable model in the harness list"];
  for (const model of candidates.slice(0, 3)) {
    try {
      const resp = await harnessJson("POST", "/v1/chat/completions", {
        model,
        messages: [{
          role: "user",
          content: [
            { type: "text", text: "Describe this image briefly in one sentence." },
            { type: "image_url", image_url: { url: dataUrl } },
          ],
        }],
        max_tokens: 120,
      }, 90000);
      const text = (((resp.choices || [{}])[0].message || {}).content || "").trim();
      if (!text) continue;
      const lowered = text.toLowerCase();
      if (REFUSAL_MARKERS.some((m) => lowered.includes(m))) continue;
      return [text, null];
    } catch {
      continue;
    }
  }
  return [null, "describe failed on every vision candidate"];
}

// ------------------------------------------------------- preserved names --
export function sanitizePreservedName(raw, storedExt) {
  let name = String(raw || "").replace(/\\/g, "/").split("/").pop();
  name = [...name].filter((ch) =>
    !/[\p{Cc}\p{Cf}]/u.test(ch) && !'"<>'.includes(ch)).join("");
  name = name.trim().replace(/^\.+/, "").trim();
  const dot = name.lastIndexOf(".");
  let stem = dot > 0 ? name.slice(0, dot) : name;
  stem = stem.trim().replace(/\.+$/, "").trim();
  if (!stem) return null;
  stem = [...stem].slice(0, 100).join("").replace(/\.+$/, "").trim();
  if (!stem) return null;
  return `${stem}.${storedExt}`;
}

export function quotePy(s) {
  // urllib.parse.quote(s, safe='')
  return encodeURIComponent(s).replace(/[!*'()]/g,
    (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

export function contentDisposition(name) {
  let fallback = name.normalize("NFKD").replace(/[^\x00-\x7f]/g, "");
  fallback = fallback.replace(/[^A-Za-z0-9._ -]+/g, "_").trim() || "file";
  return `inline; filename="${fallback}"; filename*=UTF-8''${quotePy(name)}`;
}

// ------------------------------------------------- screenshot indexer --
const shotQueue = [];
let shotWorking = false;

function requireIndexer(authorization) {
  if (!INDEXER_TOKEN) throw httpError(503, "indexer not configured");
  const want = "Bearer " + INDEXER_TOKEN;
  const a = Buffer.from(authorization || ""), b = Buffer.from(want);
  if (a.length !== b.length || !timingSafeEqual(a, b))
    throw httpError(401, "bad indexer credential");
}

function shotSidecar(fid) {
  try {
    return JSON.parse(readFileSync(join(FILES_DIR, `${fid}.meta.json`), "utf8"));
  } catch {
    return {};
  }
}

function writeSidecar(fid, sidecar) {
  writeFileSync(join(FILES_DIR, `${fid}.meta.json`), pyJsonDumps(sidecar, 2));
}

async function describeScreenshot(storedPath) {
  let dataUrl;
  try {
    const jpeg = await imagePrepJpeg(storedPath);
    dataUrl = "data:image/jpeg;base64," + jpeg.toString("base64");
  } catch (e) {
    return [null, `image prep failed: ${e.message}`];
  }
  const prompt =
    "This is a screenshot. Reply with ONLY a JSON object: " +
    '{"description": "one or two sentences: what app/screen this ' +
    'is and what is happening", "tags": ["3-8 short lowercase ' +
    'tags"], "ocr": "transcribe the visible text, up to 2000 ' +
    'chars, most important first"}';
  let text;
  try {
    const resp = await harnessJson("POST", "/v1/chat/completions", {
      model: SCREENSHOT_VISION_MODEL,
      messages: [{
        role: "user",
        content: [
          { type: "text", text: prompt },
          { type: "image_url", image_url: { url: dataUrl } },
        ],
      }],
      max_tokens: 900,
    }, 90000);
    text = ((((resp.choices || [{}])[0].message || {}).content) || "").trim();
  } catch (e) {
    return [null, `harness describe failed: ${e.constructor.name}`];
  }
  if (!text || REFUSAL_MARKERS.some((m) => text.toLowerCase().includes(m)))
    return [null, "describe refused/empty"];
  const fields = { description: text, tags: [], ocr: "" };
  const m = text.match(/\{.*\}/s);
  if (m) {
    try {
      const parsed = JSON.parse(m[0]);
      fields.description = String(parsed.description || text).trim();
      fields.tags = (parsed.tags || [])
        .map((t) => [...String(t).toLowerCase()].slice(0, 40).join(""))
        .slice(0, 8);
      fields.ocr = [...String(parsed.ocr || "")].slice(0, 4000).join("");
    } catch { /* keep raw-text fields, as the python does */ }
  }
  return [fields, null];
}

async function shotWorkerLoop() {
  if (shotWorking) return;
  shotWorking = true;
  while (shotQueue.length) {
    const fid = shotQueue.shift();
    try {
      const row = shots.get(fid);
      if (!row) continue;
      const stored = join(FILES_DIR, `${fid}.${row.ext}`);
      const [fields, error] = await describeScreenshot(stored);
      if (fields === null) {
        shots.update(fid, {
          status: "describe_failed", describe_error: error,
          describe_model: SCREENSHOT_VISION_MODEL,
        });
        continue;
      }
      const slug = shots.slugify(fields.description);
      const named = `${slug}.${row.ext}`;
      const url = `${PUBLIC_BASE}/img/${fid}/${quotePy(named)}`;
      const update = {
        description: fields.description,
        tags: fields.tags,
        slug,
        url,
        status: "described",
        describe_error: null,
        describe_model: SCREENSHOT_VISION_MODEL,
      };
      if (!row.ocr) update.ocr = fields.ocr;
      shots.update(fid, update);
      const sidecar = shotSidecar(fid);
      Object.assign(sidecar, {
        description: fields.description,
        tags: fields.tags,
        ocr: update.ocr !== undefined ? update.ocr : row.ocr,
        slug,
        preserved_name: named,
        describe_model: SCREENSHOT_VISION_MODEL,
      });
      writeSidecar(fid, sidecar);
    } catch {
      // worker must never die; row stays 'uploaded'
    }
  }
  shotWorking = false;
}

function enqueueShot(fid) {
  shotQueue.push(fid);
  shotWorkerLoop();
}

// ------------------------------------------------------------------- http --
function httpError(status, detail) {
  const e = new Error(detail);
  e.status = status;
  e.detail = detail;
  return e;
}

function jsonResponse(obj, status = 200, extraHeaders = {}) {
  // starlette JSONResponse: compact, ensure_ascii=False
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });
}

function detailResponse(status, detail, extraHeaders = {}) {
  return jsonResponse({ detail }, status, extraHeaders);
}

const KIND_BY_EXT = {
  jpg: "image", png: "image", webp: "image", gif: "image", heic: "image",
  mp3: "audio", wav: "audio", flac: "audio", ogg: "audio", m4a: "audio",
  opus: "audio", caf: "audio", aac: "audio", aiff: "audio", amr: "audio",
  wma: "audio",
  mp4: "video", webm: "video", mov: "video", mkv: "video",
  txt: "text", json: "text",
};

function fileResponse(req, path, mediaType, headers) {
  const st = statSync(path);
  const size = st.size;
  const mtimeSec = st.mtimeMs / 1000;
  const mtimeRepr = Number.isInteger(mtimeSec)
    ? mtimeSec.toFixed(1) : String(mtimeSec);
  const etag = '"' + createHash("md5")
    .update(`${mtimeRepr}-${size}`).digest("hex") + '"';
  const baseHeaders = {
    ...headers,
    "Content-Type": mediaType.startsWith("text/") &&
      !mediaType.includes("charset")
      ? `${mediaType}; charset=utf-8` : mediaType,
    "Accept-Ranges": "bytes",
    "ETag": etag,
    "Last-Modified": new Date(st.mtimeMs).toUTCString(),
  };
  const inm = req.headers.get("if-none-match");
  if (inm && inm.split(",").map((t) => t.trim().replace(/^W\//, "")).includes(etag)) {
    return new Response(null, { status: 304, headers: baseHeaders });
  }
  const range = req.headers.get("range");
  if (range) {
    const parsed = parseRange(range, size);
    if (parsed === "unsatisfiable") {
      return new Response("", {
        status: 416,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Content-Range": `bytes */${size}`,
        },
      });
    }
    if (parsed) {
      if (parsed.length === 1) {
        const [start, end] = parsed[0];
        return new Response(Bun.file(path).slice(start, end + 1), {
          status: 206,
          headers: {
            ...baseHeaders,
            "Content-Range": `bytes ${start}-${end}/${size}`,
            "Content-Length": String(end - start + 1),
          },
        });
      }
      // multipart/byteranges, starlette shape
      const boundary = randomBytes(13).toString("hex");
      const parts = [];
      for (const [start, end] of parsed) {
        parts.push(Buffer.from(
          `--${boundary}\r\nContent-Type: ${mediaType}\r\n` +
          `Content-Range: bytes ${start}-${end}/${size}\r\n\r\n`));
        parts.push(readFileSync(path).subarray(start, end + 1));
        parts.push(Buffer.from("\r\n"));
      }
      parts.push(Buffer.from(`--${boundary}--`));
      const body = Buffer.concat(parts);
      return new Response(body, {
        status: 206,
        headers: {
          ...baseHeaders,
          "Content-Type": `multipart/byteranges; boundary=${boundary}`,
          "Content-Length": String(body.length),
        },
      });
    }
  }
  return new Response(Bun.file(path), {
    status: 200,
    headers: { ...baseHeaders, "Content-Length": String(size) },
  });
}

function parseRange(header, size) {
  const m = header.match(/^bytes=(.+)$/);
  if (!m) return null;
  const ranges = [];
  for (const part of m[1].split(",")) {
    const p = part.trim().match(/^(\d*)-(\d*)$/);
    if (!p || (p[1] === "" && p[2] === "")) return null;
    let start, end;
    if (p[1] === "") {
      const suffix = parseInt(p[2], 10);
      if (suffix === 0) return "unsatisfiable";
      start = Math.max(0, size - suffix);
      end = size - 1;
    } else {
      start = parseInt(p[1], 10);
      end = p[2] === "" ? size - 1 : Math.min(parseInt(p[2], 10), size - 1);
    }
    if (start >= size || start > end) return "unsatisfiable";
    ranges.push([start, end]);
  }
  return ranges.length ? ranges : null;
}

// ------------------------------------------------------------------ routes --
async function readUploadFile(file, cap) {
  // python reads cap+1 bytes; a bigger file truncates and then fails
  // the per-kind cap check. mirror that instead of loading unbounded.
  const buf = Buffer.from(await file.slice(0, cap + 1).arrayBuffer());
  return buf;
}

async function indexerUpload(req) {
  // fastapi validates the form before the handler runs (auth is in-handler)
  const form = await req.formData().catch(() => null);
  const file = form && form.get("file");
  if (!file || typeof file === "string") throw validationError(["file"]);
  requireIndexer(req.headers.get("authorization"));
  const capturedAt = String(form.get("captured_at") || "");
  const source = String(form.get("source") ?? "folder");
  const appName = String(form.get("app") || "");
  const title = String(form.get("title") || "");
  const ocr = String(form.get("ocr") || "");
  const privacy = String(form.get("privacy") ?? "url");
  let data = await readUploadFile(file, MAX_BYTES);
  if (data.length === 0) throw httpError(400, "empty file");
  if (data.length > MAX_BYTES)
    throw httpError(413, "file is over the 10mb limit");
  const sniffed = sniffImage(data);
  if (!sniffed) throw httpError(415, "indexer accepts images only");
  let [ext, contentType] = sniffed;
  const digest = createHash("sha256").update(data).digest("hex");
  const existing = shots.getBySha(digest);
  if (existing) {
    const row = shots.touch(existing.id);
    return jsonResponse({
      ok: true, deduped: true, id: row.id, url: row.url, status: row.status,
    });
  }
  const dims = await imageDimensions(data, ext);
  if (!dims) throw httpError(415, "unreadable image");
  const [width, height] = dims;
  if (ext === "png" || ext === "jpg") {
    const webp = await toWebpIfSmaller(data, ext);
    if (webp) {
      data = webp;
      ext = "webp";
      contentType = "image/webp";
    }
  }
  const fid = randomBytes(12).toString("hex"); // 24 hex
  writeFileSync(join(FILES_DIR, `${fid}.${ext}`), data);
  const stamp = capturedAt || nowIso();
  const slug = shots.slugify(
    stamp.replace(/[^0-9]+/g, "-").slice(0, 16) + " " + (appName || title));
  const named = `${slug}.${ext}`;
  const url = `${PUBLIC_BASE}/img/${fid}/${quotePy(named)}`;
  const sidecar = {
    id: fid, kind: "image", description: null,
    describe_error: null, original_name: file.name || "",
    content_type: contentType, size: data.length,
    uploaded_at: nowIso(),
    captured_at: stamp, source, app: appName,
    title, ocr: ocr || null, tags: [],
    privacy, slug, preserved_name: named,
    sha256: digest, width, height,
    screenshot: true,
  };
  writeSidecar(fid, sidecar);
  const row = shots.insert({
    id: fid, sha256: digest, url, slug,
    ext, captured_at: stamp, source,
    app: appName, title, width,
    height, size: data.length, ocr: ocr || null,
    privacy, status: "uploaded",
  });
  enqueueShot(fid);
  return jsonResponse({
    ok: true, deduped: false, id: fid, url, status: row.status,
  });
}

function validationError(fields) {
  const e = new Error("validation");
  e.status = 422;
  e.validation = fields.map((field) => ({
    type: "missing", loc: ["body", field], msg: "Field required",
    input: null,
  }));
  return e;
}

function parseLimit(url) {
  const raw = url.searchParams.get("limit");
  if (raw === null) return 20;
  if (!/^-?\d+$/.test(raw.trim())) {
    const e = new Error("validation");
    e.status = 422;
    e.validation = [{
      type: "int_parsing", loc: ["query", "limit"],
      msg: "Input should be a valid integer, unable to parse string as an integer",
      input: raw,
    }];
    throw e;
  }
  return parseInt(raw, 10);
}

async function upload(req) {
  const form = await req.formData().catch(() => null);
  const file = form && form.get("file");
  const token = form && form.get("token");
  const missing = [];
  if (!file || typeof file === "string") missing.push("file");
  if (token === null || token === undefined) missing.push("token");
  if (missing.length) throw validationError(missing);
  const describe = String(form.get("describe") ?? "0");
  const preserveName = String(form.get("preserve_name") ?? "0");
  if (!verifyToken(String(token)))
    throw httpError(401, "bad or expired upload token");
  let data = await readUploadFile(file, MAX_VIDEO_BYTES);
  if (data.length === 0) throw httpError(400, "empty file");
  let sniffed = sniffImage(data);
  let kind = sniffed ? "image" : null;
  if (!sniffed) {
    sniffed = sniffVideo(data);
    kind = sniffed ? "video" : null;
  }
  if (!sniffed) {
    sniffed = sniffAudio(data);
    kind = sniffed ? "audio" : null;
  }
  if (!sniffed) {
    sniffed = sniffText(data);
    kind = sniffed ? "text" : null;
  }
  if (!sniffed) {
    throw httpError(415,
      "only images, audio, video, text and json are accepted " +
      "(jpeg, png, webp, gif, heic; mp3, wav, flac, ogg, m4a, opus, " +
      "caf, aac, aiff, amr, wma; mp4, webm, mov, mkv; txt, json)");
  }
  let [ext, contentType] = sniffed;
  const cap = { image: MAX_BYTES, audio: MAX_AUDIO_BYTES,
                video: MAX_VIDEO_BYTES }[kind] ?? MAX_TEXT_BYTES;
  if (data.length > cap)
    throw httpError(413, `file is over the ${Math.floor(cap / 1048576)}mb limit`);
  let transcodedFrom = null;
  if (kind === "audio" && ext !== "mp3") {
    const mp3 = await transcodeToMp3(data, ext);
    if (mp3 !== null) {
      transcodedFrom = ext;
      data = mp3;
      ext = "mp3";
      contentType = "audio/mpeg";
    }
  }
  const fid = randomBytes(8).toString("hex");
  const stored = join(FILES_DIR, `${fid}.${ext}`);
  writeFileSync(stored, data);
  const wantDescribe = ["1", "true", "yes", "on"]
    .includes(describe.trim().toLowerCase());
  let description = null, describeError = null;
  if (kind === "image" && wantDescribe) {
    [description, describeError] = await describeImage(stored);
  }
  const sidecar = {
    id: fid,
    kind,
    description,
    describe_error: describeError,
    original_name: file.name || "",
    content_type: contentType,
    size: data.length,
    uploaded_at: nowIso(),
  };
  if (transcodedFrom) sidecar.transcoded_from = transcodedFrom;
  let preserved = null;
  if (["1", "true", "yes", "on"].includes(preserveName.trim().toLowerCase()))
    preserved = sanitizePreservedName(file.name || "", ext);
  if (preserved) sidecar.preserved_name = preserved;
  writeSidecar(fid, sidecar);
  let url = `${PUBLIC_BASE}/${MODALITY_PATH[kind]}/${fid}`;
  if (preserved) url += "/" + quotePy(preserved);
  const out = {
    ok: true,
    id: fid,
    url,
    description,
    describe_error: describeError,
    content_type: contentType,
    size: data.length,
  };
  if (preserved) out.filename = preserved;
  return jsonResponse(out);
}

function serveModality(req, modality, fid) {
  if (!Object.values(MODALITY_PATH).includes(modality))
    throw httpError(404, "not found");
  if (!/^[0-9a-f]{16,32}$/.test(fid)) throw httpError(404, "not found");
  let sidecarName = `${fid}.meta.json`;
  if (!existsSync(join(FILES_DIR, sidecarName))) sidecarName = `${fid}.json`;
  if (!existsSync(join(FILES_DIR, sidecarName)))
    throw httpError(404, "not found");
  let sidecar;
  try {
    sidecar = JSON.parse(readFileSync(join(FILES_DIR, sidecarName), "utf8"));
  } catch {
    throw httpError(404, "not found");
  }
  const matches = readdirSync(FILES_DIR)
    .filter((n) => n.startsWith(`${fid}.`) && n !== sidecarName);
  if (matches.length !== 1) throw httpError(404, "not found");
  const matchExt = matches[0].slice(fid.length + 1);
  const kind = sidecar.kind || KIND_BY_EXT[matchExt] || "";
  if (MODALITY_PATH[kind] !== modality) throw httpError(404, "not found");
  return fileResponse(req, join(FILES_DIR, matches[0]),
    sidecar.content_type || "application/octet-stream", {
      "Cache-Control": "public, max-age=31536000, immutable",
      "X-Content-Type-Options": "nosniff",
      "Content-Disposition": contentDisposition(
        sidecar.preserved_name || `${fid}.${matchExt}`),
    });
}

function serveSidecar(req, fid) {
  if (!/^[0-9a-f]{16,32}$/.test(fid)) throw httpError(404, "not found");
  let name = `${fid}.meta.json`;
  if (!existsSync(join(FILES_DIR, name))) name = `${fid}.json`;
  if (!existsSync(join(FILES_DIR, name))) throw httpError(404, "not found");
  return fileResponse(req, join(FILES_DIR, name), "application/json", {
    "Cache-Control": "public, max-age=31536000",
    "X-Content-Type-Options": "nosniff",
  });
}

function serveFile(req, fid, ext) {
  if (!/^[0-9a-f]{16,32}$/.test(fid)) throw httpError(404, "not found");
  const name = `${fid}.${ext}`;
  // ext never carries a slash (single path segment), but refuse anything
  // that would escape FILES_DIR anyway
  if (basename(name) !== name || !existsSync(join(FILES_DIR, name)))
    throw httpError(404, "not found");
  const media = {
    jpg: "image/jpeg", png: "image/png", webp: "image/webp",
    gif: "image/gif", heic: "image/heic",
    mp3: "audio/mpeg", wav: "audio/wav", flac: "audio/flac",
    ogg: "audio/ogg", m4a: "audio/mp4", opus: "audio/opus",
  }[ext] || "application/octet-stream";
  let dispName = `${fid}.${ext}`;
  try {
    const sidecar = JSON.parse(
      readFileSync(join(FILES_DIR, `${fid}.meta.json`), "utf8"));
    if (sidecar.preserved_name) dispName = sidecar.preserved_name;
  } catch { /* no sidecar: disposition is the stored name */ }
  return fileResponse(req, join(FILES_DIR, name), media, {
    "Cache-Control": "public, max-age=31536000, immutable",
    "X-Content-Type-Options": "nosniff",
    "Content-Disposition": contentDisposition(dispName),
  });
}

// route table: [method, pattern segments (":name" captures), handler]
// registration order mirrors the fastapi original.
const routes = [
  ["POST", ["img"], (req) => indexerUpload(req)],
  ["GET", ["screenshots", "search"], (req, _p, url) => {
    const limit = parseLimit(url);
    requireIndexer(req.headers.get("authorization"));
    const q = url.searchParams.get("q") || "";
    return jsonResponse({ ok: true, query: q, results: shots.search(q, limit) });
  }],
  ["GET", ["screenshots", "recent"], (req, _p, url) => {
    const limit = parseLimit(url);
    requireIndexer(req.headers.get("authorization"));
    return jsonResponse({ ok: true, results: shots.recent(limit) });
  }],
  ["GET", ["screenshots", ":fid"], (req, p) => {
    requireIndexer(req.headers.get("authorization"));
    const row = shots.get(p.fid);
    if (!row) throw httpError(404, "not found");
    return jsonResponse({ ok: true, result: row });
  }],
  ["POST", ["screenshots", "ingest"], async (req) => {
    requireIndexer(req.headers.get("authorization"));
    let body;
    try {
      body = await req.json();
    } catch {
      return new Response("Internal Server Error", { status: 500 });
    }
    if (!body || typeof body !== "object" || Array.isArray(body))
      return new Response("Internal Server Error", { status: 500 });
    let row = null;
    if (body.id) row = shots.get(String(body.id));
    else if (body.sha256) row = shots.getBySha(String(body.sha256));
    if (!row) throw httpError(404, "not found");
    const fields = {};
    for (const k of ["ocr", "title", "app", "source", "captured_at",
                     "privacy", "description", "tags"]) {
      if (k in body) fields[k] = body[k];
    }
    const updated = shots.update(row.id, fields);
    const sidecar = shotSidecar(row.id);
    Object.assign(sidecar, fields);
    writeSidecar(row.id, sidecar);
    return jsonResponse({ ok: true, result: updated });
  }],
  ["DELETE", ["screenshots", ":fid"], (req, p) => {
    requireIndexer(req.headers.get("authorization"));
    const row = shots.get(p.fid);
    if (!row) throw httpError(404, "not found");
    for (const name of readdirSync(FILES_DIR)) {
      if (name.startsWith(`${p.fid}.`)) {
        try { unlinkSync(join(FILES_DIR, name)); } catch { /* gone */ }
      }
    }
    shots.remove(p.fid);
    return jsonResponse({ ok: true, deleted: p.fid });
  }],
  ["GET", ["health"], () => jsonResponse({ ok: true })],
  ["GET", [], () => jsonResponse({ service: "up", ok: true })],
  // fastapi's auto docs surface, kept so the flip drops no route
  ["GET", ["openapi.json"], () => jsonResponse({
    openapi: "3.1.0",
    info: { title: "up", version: "0.1.0" },
    paths: Object.fromEntries([
      ["/img", "post"], ["/screenshots/search", "get"],
      ["/screenshots/recent", "get"], ["/screenshots/{fid}", "get"],
      ["/screenshots/ingest", "post"], ["/health", "get"], ["/", "get"],
      ["/upload", "post"], ["/{modality}/{fid}", "get"],
      ["/{modality}/{fid}/{name}", "get"], ["/{fid}.json", "get"],
      ["/{fid}.{ext}", "get"],
    ].map(([path, method]) => [path, {
      [method]: { responses: { 200: { description: "Successful Response" } } },
    }])),
  })],
  ["GET", ["docs"], () => new Response(
    `<!DOCTYPE html><html><head><meta name="viewport" ` +
    `content="width=device-width, initial-scale=1.0">` +
    `<link type="text/css" rel="stylesheet" ` +
    `href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css">` +
    `<title>up - Swagger UI</title></head><body><div id="swagger-ui"></div>` +
    `<script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>` +
    `<script>SwaggerUIBundle({url:"/openapi.json",dom_id:"#swagger-ui"})</script>` +
    `</body></html>`,
    { headers: { "Content-Type": "text/html; charset=utf-8" } })],
  ["GET", ["redoc"], () => new Response(
    `<!DOCTYPE html><html><head><title>up - ReDoc</title>` +
    `<meta charset="utf-8"/><meta name="viewport" ` +
    `content="width=device-width, initial-scale=1"></head><body>` +
    `<redoc spec-url="/openapi.json"></redoc>` +
    `<script src="https://cdn.jsdelivr.net/npm/redoc@next/bundles/redoc.standalone.js"></script>` +
    `</body></html>`,
    { headers: { "Content-Type": "text/html; charset=utf-8" } })],
  ["POST", ["upload"], (req) => upload(req)],
  ["GET", [":modality", ":fid"], (req, p) => serveModality(req, p.modality, p.fid)],
  ["GET", [":modality", ":fid", ":name"], (req, p) =>
    serveModality(req, p.modality, p.fid)],
  // sidecar before serve-file: /<fid>.json also matches /<fid>.<ext>
  ["GET", [":file"], (req, p) => {
    const dot = p.file.indexOf(".");
    if (dot < 0) throw httpError(404, "Not Found");
    const fid = p.file.slice(0, dot);
    const ext = p.file.slice(dot + 1);
    if (ext === "json") return serveSidecar(req, fid);
    return serveFile(req, fid, ext);
  }],
];

function matchRoute(segments) {
  const pathMatches = [];
  for (const [method, pattern, handler] of routes) {
    if (pattern.length !== segments.length) continue;
    const params = {};
    let ok = true;
    for (let i = 0; i < pattern.length; i++) {
      if (pattern[i].startsWith(":")) {
        if (segments[i] === "") { ok = false; break; }
        params[pattern[i].slice(1)] = segments[i];
      }
      else if (pattern[i] !== segments[i]) { ok = false; break; }
    }
    if (ok) pathMatches.push([method, handler, params]);
  }
  return pathMatches;
}

async function handle(req) {
  const url = new URL(req.url);
  const segments = url.pathname.split("/").slice(1)
    .map((s) => { try { return decodeURIComponent(s); } catch { return s; } });
  // fastapi: "/" is root; "/health/" does not match "/health"
  const segs = (segments.length === 1 && segments[0] === "") ? [] : segments;
  const matches = matchRoute(segs);
  if (matches.length === 0) {
    if (segs.length > 1 && segs[segs.length - 1] === "" &&
        matchRoute(segs.slice(0, -1)).length > 0) {
      const target = new URL(url);
      target.pathname = url.pathname.replace(/\/+$/, "") || "/";
      return new Response("", {
        status: 307, headers: { Location: target.toString() } });
    }
    return detailResponse(404, "Not Found");
  }
  const found = matches.find(([m]) => m === req.method);
  if (!found) {
    const allow = [...new Set(matches.map(([m]) => m))].join(", ");
    return detailResponse(405, "Method Not Allowed", { Allow: allow });
  }
  try {
    return await found[1](req, found[2], url);
  } catch (e) {
    if (e.validation) return jsonResponse({ detail: e.validation }, 422);
    if (e.status) return detailResponse(e.status, e.detail);
    console.error(e);
    return new Response("Internal Server Error", { status: 500 });
  }
}

function withCors(req, resp) {
  const origin = req.headers.get("origin");
  const headers = new Headers(resp.headers);
  headers.set("Vary", "Origin");
  if (origin && CORS_ORIGINS.includes(origin))
    headers.set("Access-Control-Allow-Origin", origin);
  return new Response(resp.body, { status: resp.status, headers });
}

export function createFetchHandler() {
  return async (req) => {
    const origin = req.headers.get("origin");
    // cors preflight (starlette CORSMiddleware shape)
    if (req.method === "OPTIONS" && origin &&
        req.headers.get("access-control-request-method")) {
      const headers = {
        "Vary": "Origin, Access-Control-Request-Method, " +
          "Access-Control-Request-Headers, " +
          "Access-Control-Request-Private-Network",
        "Content-Type": "text/plain; charset=utf-8",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Max-Age": "600",
      };
      if (!CORS_ORIGINS.includes(origin)) {
        return new Response("Disallowed CORS origin",
          { status: 400, headers });
      }
      headers["Access-Control-Allow-Origin"] = origin;
      if (!["GET", "POST", "OPTIONS"].includes(
          req.headers.get("access-control-request-method"))) {
        return new Response("Disallowed CORS method",
          { status: 400, headers });
      }
      const reqHeaders = req.headers.get("access-control-request-headers");
      if (reqHeaders) headers["Access-Control-Allow-Headers"] = reqHeaders;
      return new Response("OK", { status: 200, headers });
    }
    return withCors(req, await handle(req));
  };
}

if (import.meta.main) {
  if (!SECRET) {
    console.error("UPLOAD_TOKEN_SECRET is not set (see up.env)");
    process.exit(1);
  }
  mkdirSync(FILES_DIR, { recursive: true });
  shots.init(SCREENSHOT_DB);
  Bun.serve({
    hostname: "127.0.0.1",
    port: PORT,
    // video cap is 100mb read into memory; bun's default body limit is
    // 128mb, keep headroom for multipart framing like uvicorn had none
    maxRequestBodySize: MAX_VIDEO_BYTES + 16 * 1024 * 1024,
    fetch: createFetchHandler(),
  });
  console.log(`up listening on 127.0.0.1:${PORT}`);
}
