/* © English with Elina. All rights reserved. */
/* Service worker of the locked copy: opens the encrypted files with the key this phone got from the password.
   The app itself registers "sw.js" too, so this file must keep that name. m.bin = the encrypted list (path -> file),
   checked at each opening of the page; f/* never change under one name, so the stored copy is used first (offline too). */
"use strict";
var CACHE = "elina-lock-1", WAIT = 4000;
var SCOPE = new URL(self.registration.scope).pathname, HERE = self.location.origin + SCOPE;
var OPEN = /^(sw\.js|k\.json|m\.bin|manifest\.webmanifest|README\.md|icons\/.*|f\/.*)$/;
var KEY = null, LIST = null, AUDIO = [];

self.addEventListener("install", function (e) { e.waitUntil(self.skipWaiting()); });
self.addEventListener("activate", function (e) { e.waitUntil(self.clients.claim()); });

/* the key: {kid, key} in IndexedDB, put there by the lock page; the key cannot be read out, only used */
function db(mode, fn) {
  return new Promise(function (ok, no) {
    var r = indexedDB.open("elina-lock", 1);
    r.onupgradeneeded = function () { r.result.createObjectStore("k"); };
    r.onerror = function () { no(r.error); };
    r.onsuccess = function () {
      var d = r.result, t = d.transaction("k", mode), q = fn(t.objectStore("k"));
      t.oncomplete = function () { d.close(); ok(q.result); };
      t.onerror = t.onabort = function () { d.close(); no(t.error); };
    };
  });
}
async function getKey() { return KEY || (KEY = (await db("readonly", function (s) { return s.get("key"); })) || null); }

function text(b) { return new TextDecoder().decode(b); }
function hex(u) { return Array.prototype.map.call(u, function (x) { return (x + 256).toString(16).slice(1); }).join(""); }
function unseal(key, buf, aad) {
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12), additionalData: new TextEncoder().encode(aad) }, key, buf.slice(12));
}
function unzip(buf) { return new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer(); }

/* the list from raw bytes: null = not our file (a Wi-Fi login page, a broken download); "old" = the owner made a new master key.
   Only the site's own list may take the key away: a stored list from before a new key would delete the new one. */
async function readList(buf, stored) {
  if (buf.byteLength < 40 || text(buf.slice(0, 4)) !== "ELK1") return null;
  var kid = hex(new Uint8Array(buf, 4, 8)), k = await getKey();
  if (k && k.kid !== kid) { KEY = null; k = await getKey(); }
  if (!k) return "old";
  if (k.kid !== kid && stored) return null;
  if (k.kid !== kid) { KEY = null; await db("readwrite", function (s) { return s.delete("key"); }); return "old"; }
  try { return JSON.parse(text(await unseal(k.key, buf.slice(12), "list:" + kid))).files; } catch (x) { return null; }
}
async function storedList() {
  if (LIST) return LIST;
  var r = await (await caches.open(CACHE)).match(HERE + "m.bin");
  var l = r ? await readList(await r.arrayBuffer(), true) : null;
  return LIST = l && l !== "old" ? l : null;
}
async function netList() {
  var r = await fetch(HERE + "m.bin", { cache: "no-cache" });
  if (!r.ok) return null;
  var buf = await r.arrayBuffer(), l = await readList(buf);
  if (l && l !== "old") {
    var c = await caches.open(CACHE), use = {};
    await c.put(HERE + "m.bin", new Response(buf));
    Object.keys(l).forEach(function (p) { use[HERE + "f/" + l[p][0]] = 1; });
    (await c.keys()).forEach(function (q) { if (q.url.indexOf(HERE + "f/") === 0 && !use[q.url]) c.delete(q); });
  }
  return l;
}
/* at each opening: the newest list, or the stored one when offline or slow */
async function freshList(e) {
  var old = await storedList(), net = netList().catch(function () { return null; });
  e.waitUntil(net);
  var l = await (old ? Promise.race([net, new Promise(function (ok) { setTimeout(ok, WAIT, null); })]) : net);
  if (l === "old") { LIST = null; return l; }
  return LIST = l || old;
}

async function fileData(ent) {
  var i, k = await getKey(), c = await caches.open(CACHE), u = HERE + "f/" + ent[0], r, buf, out;
  for (i = 0; i < AUDIO.length; i++) if (AUDIO[i][0] === ent[0]) return AUDIO[i][1];
  if ((r = await c.match(u))) {
    try { out = await unseal(k.key, await r.arrayBuffer(), ent[0]); } catch (x) { await c.delete(u); }
  }
  if (!out) {
    r = await fetch(u);
    if (r.status === 404) return null;
    if (!r.ok) throw new Error("net " + r.status);
    buf = await r.arrayBuffer();
    out = await unseal(k.key, buf, ent[0]);                       /* only a file that opens is kept */
    await c.put(u, new Response(buf)).catch(function () {});      /* a full phone must not stop the page */
  }
  if (ent[2]) out = await unzip(out);
  if (/^(audio|video)/.test(ent[1])) { AUDIO.push([ent[0], out]); if (AUDIO.length > 3) AUDIO.shift(); }
  return out;
}

/* iPhones ask for sound in parts and play nothing without a 206 answer */
function answer(req, buf, type) {
  var n = buf.byteLength, h = { "Content-Type": type, "Accept-Ranges": "bytes", "Cache-Control": "no-store" };
  var m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get("range") || ""), a, b;
  if (!m || (!m[1] && !m[2])) { h["Content-Length"] = String(n); return new Response(buf, { headers: h }); }
  if (m[1]) { a = +m[1]; b = m[2] ? Math.min(+m[2], n - 1) : n - 1; } else { a = Math.max(0, n - +m[2]); b = n - 1; }
  if (a > b) { h["Content-Range"] = "bytes */" + n; return new Response(null, { status: 416, headers: h }); }
  h["Content-Range"] = "bytes " + a + "-" + b + "/" + n; h["Content-Length"] = String(b - a + 1);
  return new Response(buf.slice(a, b + 1), { status: 206, headers: h });
}
function offPage() {
  return new Response('<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<body style="font:16px/2 Tahoma,sans-serif;text-align:center;padding:30vh 24px 0;background:#F3F2EE;color:#333">اینترنت وصل نیست یا کند است.<br>' +
    '<button onclick="location.reload()" style="font:inherit;margin-top:16px;padding:8px 24px;border-radius:14px;border:1px solid #999;background:#fff;color:#333">دوباره</button>',
    { status: 503, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function serve(e, req, rel) {
  var nav = req.mode === "navigate", list, ent, buf;
  if (!(await getKey())) return nav ? fetch(req) : new Response("", { status: 403 });
  try {
    list = nav ? await freshList(e) : await storedList();
    if (list === "old") return fetch(HERE, { cache: "reload" });  /* locked again: the lock page */
    if (!list) return nav ? offPage() : new Response("", { status: 503 });
    if (nav && (!rel || !list[rel])) rel = "index.html";
    ent = Object.prototype.hasOwnProperty.call(list, rel) ? list[rel] : null;
    if (!ent) return new Response("", { status: 404 });
    buf = await fileData(ent);
    if (!buf) {                                                   /* a newer version came out meanwhile */
      list = await netList(); ent = list && list !== "old" && list[rel];
      if (ent) { LIST = list; buf = await fileData(ent); }
      if (!buf) return new Response("", { status: 404 });
    }
    return answer(req, buf, ent[1]);
  } catch (x) {
    if (nav) return offPage();
    return Response.error();
  }
}

self.addEventListener("fetch", function (e) {
  var req = e.request, url = new URL(req.url), rel;
  if (req.method !== "GET" || url.origin !== self.location.origin || url.pathname.indexOf(SCOPE) !== 0) return;
  try { rel = decodeURIComponent(url.pathname.slice(SCOPE.length)); } catch (x) { return; }
  if (OPEN.test(rel)) return;
  e.respondWith(serve(e, req, rel));
});
