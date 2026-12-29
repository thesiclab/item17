// SPDX-License-Identifier: Apache-2.0
// The approval page script (adapt/static/approve.js) in node with a small fake DOM: the challenges, a deny link,
// a lost answer after a signature, batch, phone alerts on and off, and the service worker's alert.
// Run: node tests/js/test_approve_page.mjs
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { createHash, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const require = createRequire(import.meta.url);
if (!globalThis.crypto) globalThis.crypto = webcrypto;
const page = require("../../adapt/static/approve.js");

class El {
  constructor(tag) { this.tag = tag; this.children = []; this.textContent = ""; this.listeners = {}; this.attrs = {};
                     this.disabled = false; this.className = ""; }
  appendChild(c) { this.children.push(c); c.parent = this; return c; }
  removeChild(c) { this.children = this.children.filter((x) => x !== c); }
  get firstChild() { return this.children[0] || null; }
  addEventListener(ev, fn) { this.listeners[ev] = fn; }
  getAttribute(k) { return this.attrs[k]; }
  click() { return this.listeners.click && this.listeners.click(); }
  all() { return [this, ...this.children.flatMap((c) => c.all())]; }
}

function env(routes, path, hash = "") {
  const ids = { main: new El("main"), status: new El("p"), host: new El("p") };
  const meta = new El("meta");
  meta.attrs.content = "homebox";
  const calls = [];
  const e = {
    calls,
    location: { pathname: path, hash, hostname: "approve.example.com", assign(u) { calls.push(["assign", u]); } },
    document: { getElementById: (id) => ids[id], querySelector: () => meta, createElement: (t) => new El(t) },
    navigator: { credentials: { get: async () => fakeCred() } },
    setTimeout: (fn) => fn(),
    addEventListener() {},
    async fetch(url, opts) {
      const body = opts.body ? JSON.parse(opts.body) : undefined;
      calls.push([url, body]);
      const r = routes[url];
      if (r === "throw") throw new TypeError("network");
      const ans = typeof r === "function" ? r(body) : r;
      return { status: ans ? 200 : 404, json: async () => ans || {} };
    },
  };
  e.ids = ids;
  return e;
}

function fakeCred() {
  const b = (n) => new Uint8Array(n).fill(7).buffer;
  return { rawId: b(16), response: { authenticatorData: b(37), clientDataJSON: b(20), signature: b(70),
                                    userHandle: null } };
}

const record = { v: 2, kind: "touch", request: "q20300102120000-0123abcd", host: "homebox", target_credential: null,
                 subject: { action: "github-issue", actions: ["github-issue"], args_sha256: "ab".repeat(32),
                            door: "github", summary: ["open an issue"] },
                 issued: 1, not_after: 2000000000, nonce: "00".repeat(16), rp_id: "approve.example.com",
                 origin: "https://approve.example.com" };
const recordB64u = page.b64uEncode(new TextEncoder().encode(JSON.stringify(record)));
const approvers = { v: 1, rp_id: "approve.example.com", credentials: [
  { id: "BBBBBBBBBBBBBBBBBBBBBB", label: "phone", kind: "platform" },
  { id: "CCCCCCCCCCCCCCCCCCCCCC", label: "desk", kind: "desk" }] };
const begin = { v: 1, ok: true, record_b64u: recordB64u, gate: { title: "open an issue" }, approvers };
const flush = () => new Promise((r) => setTimeout(r, 5));
const texts = (el) => el.all().map((x) => x.textContent).join("|");
const buttons = (el) => el.all().filter((x) => x.tag === "button");

// challenges: computed over the exact record bytes, with the public prefixes (tests/test_approve_web.py checks
// the same values against the Python verifier)
{
  const enc = new TextEncoder();
  const raw = page.b64uDecode(recordB64u);
  const want = new Uint8Array(await crypto.subtle.digest("SHA-256",
    new Uint8Array([...enc.encode("item17-approve/v2\n"), ...raw])));
  assert.deepEqual(await page.recordChallenge(recordB64u), want);
  assert.notDeepEqual(await page.denyChallenge(recordB64u), want);
  assert.deepEqual(page.batchIds("#q20300102120000-0123abcd,bad,q20300102120000-0123abcd"),
                   ["q20300102120000-0123abcd"]);
  assert.deepEqual(page.allowList(approvers).length, 1);       // the desk key never signs on the page
}

// a #deny link: Deny only, no approve control
{
  const e = env({ "/api/begin": begin }, "/r/q20300102120000-0123abcd", "#deny");
  new page.Page(e).start();
  await flush(); await flush();
  const labels = buttons(e.ids.main).map((b) => b.textContent);
  assert.ok(labels.includes("Deny with your fingerprint"), labels);
  assert.ok(!labels.some((l) => l.startsWith("Approve")), labels);
  assert.match(texts(e.ids.main), /open an issue/);
}

// a root service's document: shown as characters in a part that opens; no Approve when its hash is not the signed one
{
  const text = "#!/bin/sh\necho '<img src=x onerror=alert(1)>'\n";
  const args_sha256 = createHash("sha256").update(text).digest("hex");
  const doc = { ...record, subject: { ...record.subject, door: "root_service", args_sha256 } };
  const answer = { ...begin, record_b64u: page.b64uEncode(new TextEncoder().encode(JSON.stringify(doc))) };
  const open = async (a) => {
    const e = env({ "/api/begin": a }, "/r/q20300102120000-0123abcd");
    new page.Page(e).start();
    for (let i = 0; i < 5; i++) await flush();
    return { pre: e.ids.main.all().find((x) => x.tag === "pre"), main: e.ids.main,
             labels: buttons(e.ids.main).map((b) => b.textContent) };
  };
  const good = await open({ ...answer, text });
  assert.equal(good.pre.textContent, text);
  assert.equal(good.pre.children.length, 0);
  assert.equal(good.pre.parent.tag, "details");
  assert.match(texts(good.main), /\(2 lines\)/);
  assert.ok(good.labels.some((l) => l.startsWith("Approve")), good.labels);
  for (const wrong of [text + " ", "", null]) {
    const bad = await open({ ...answer, text: wrong });
    assert.equal(bad.pre, undefined);
    assert.ok(!bad.labels.some((l) => l.startsWith("Approve")), bad.labels);
    assert.ok(bad.labels.includes("Deny"), bad.labels);
    assert.match(texts(bad.main), /cannot be approved here/);
  }
  assert.doesNotMatch(readFileSync(new URL("../../adapt/static/approve.js", import.meta.url), "utf8"),
                      /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
}

// a lost answer after the signature: never stuck on Verifying, the button comes back
{
  const e = env({ "/api/begin": begin, "/api/finish": "throw" }, "/r/q20300102120000-0123abcd");
  new page.Page(e).start();
  await flush(); await flush();
  const approve = buttons(e.ids.main).find((b) => b.textContent.startsWith("Approve"));
  approve.click();
  for (let i = 0; i < 10; i++) await flush();
  assert.equal(e.ids.status.textContent, page.noAnswerText("homebox"));
  assert.equal(approve.disabled, false);
}

// an approval: finish, then the state until the executor answered
{
  let n = 0;
  const e = env({ "/api/begin": begin, "/api/finish": { v: 1, ok: true, state: "sending" },
                  "/api/status/q20300102120000-0123abcd": () => (n++ ? { state: "ok", line: "GRANT" }
                                                                         : { state: "sending" }) },
                "/r/q20300102120000-0123abcd");
  new page.Page(e).start();
  await flush(); await flush();
  buttons(e.ids.main).find((b) => b.textContent.startsWith("Approve")).click();
  for (let i = 0; i < 20; i++) await flush();
  assert.equal(e.ids.status.textContent, "Approved: GRANT.");
  const finish = e.calls.find((c) => c[0] === "/api/finish")[1];
  assert.deepEqual(Object.keys(finish).sort(), ["assertion", "request"]);
  assert.equal(finish.assertion.user_handle, null);
}

// a deny: signed and relayed to /api/deny
{
  const e = env({ "/api/begin": begin, "/api/deny": { v: 1, ok: true, state: "refused" } },
                "/r/q20300102120000-0123abcd");
  new page.Page(e).start();
  await flush(); await flush();
  buttons(e.ids.main).find((b) => b.textContent === "Deny").click();
  for (let i = 0; i < 10; i++) await flush();
  assert.equal(e.ids.status.textContent, "Denied.");
}

// batch: one fingerprint, one finish_batch with every member's challenge
{
  const e = env({ "/api/begin": begin, "/api/finish_batch": { v: 1, ok: true, n: 1 },
                  "/api/pending": { v: 1, ok: true, pending: [], batch: ["q20300102120000-0123abcd"] } }, "/b",
                "#q20300102120000-0123abcd");
  new page.Page(e).start();
  for (let i = 0; i < 10; i++) await flush();
  buttons(e.ids.main).find((b) => b.textContent.startsWith("Approve")).click();
  for (let i = 0; i < 10; i++) await flush();
  const fb = e.calls.find((c) => c[0] === "/api/finish_batch")[1];
  assert.deepEqual(fb.requests, ["q20300102120000-0123abcd"]);
  assert.equal(fb.batch[0], page.b64uEncode(await page.recordChallenge(recordB64u)));
}

// home: cards, for installed doors
{
  const e = env({ "/api/reviews": { v: 1, ok: true, reviews: [{ id: "q20300102120000-0123abcd", who: "gate",
                                                               operation: "github-issue: open an issue",
                                                               tier: "touch" }] },
                  "/api/state": { v: 1, ok: true, window: null }, "/api/approvers": { v: 1, approvers },
                  "/api/tiers": { v: 1, ok: true, rows: [] } }, "/");
  new page.Page(e).start();
  for (let i = 0; i < 10; i++) await flush();
  const t = texts(e.ids.main);
  assert.match(t, /github-issue: open an issue/);
  assert.doesNotMatch(t, /Phone alerts/);                      // this host has no push key
  assert.doesNotMatch(t, /Phone alerts/);
  buttons(e.ids.main).find((b) => b.textContent === "Deny").click();
  assert.deepEqual(e.calls.at(-1), ["assign", "/r/q20300102120000-0123abcd#deny"]);
}

// phone alerts: a passkey signs each change over its one-time token; a phone keeps its address when the passkey
// question is cancelled, and the page says so when an address made with an earlier key had to go
const oldEndpoint = "https://fcm.googleapis.com/fcm/send/" + "o".repeat(20);
const newEndpoint = "https://fcm.googleapis.com/fcm/send/" + "n".repeat(20);
const oldId = createHash("sha256").update(oldEndpoint).digest("hex").slice(0, 8);
async function alerts(button, { newKey = false, cancel = false } = {}) {
  const token = "T".repeat(22);
  const e = env({ "/api/reviews": { v: 1, ok: true, reviews: [] }, "/api/state": { v: 1, ok: true, window: null },
                  "/api/approvers": { v: 1, approvers }, "/api/tiers": { v: 1, ok: true, rows: [] },
                  "/api/push/key": { v: 1, vapid_public: "B".repeat(87) },
                  "/api/push/state": { v: 1, ok: true, subscriptions: [{ id: oldId, label: "phone", added: 1 }] },
                  "/api/push/begin": { v: 1, ok: true, token }, "/api/push/finish": { v: 1, ok: true, id: oldId },
                  "/api/push/off/begin": { v: 1, ok: true, token }, "/api/push/off/finish": { v: 1, ok: true } }, "/");
  const got = { e, live: oldEndpoint, token };
  e.PushManager = function () {};
  e.Notification = { requestPermission: async () => "granted" };
  e.navigator.serviceWorker = { ready: Promise.resolve({ pushManager: {
    getSubscription: async () => got.live && { endpoint: got.live, unsubscribe: async () => { got.live = null; } },
    subscribe: async () => {
      if (newKey && got.live) throw Object.assign(new Error("another key"), { name: "InvalidStateError" });
      got.live = got.live || newEndpoint;
      return { endpoint: got.live };
    } } }) };
  e.navigator.credentials.get = async (o) => {
    got.signed = o.publicKey;
    if (cancel) throw Object.assign(new Error("cancelled"), { name: "NotAllowedError" });
    return fakeCred();
  };
  new page.Page(e).start();
  for (let i = 0; i < 10; i++) await flush();
  buttons(e.ids.main).find((b) => b.textContent.startsWith(button)).click();
  for (let i = 0; i < 30; i++) await flush();
  got.status = e.ids.status.textContent;
  got.sent = (path) => (e.calls.find((c) => c[0] === path) || [])[1];
  return got;
}
{
  const on = await alerts("Turn on alerts");
  assert.equal(on.status, "Alerts are on for this phone.");
  assert.deepEqual(on.sent("/api/push/begin"), { endpoint: oldEndpoint });
  assert.deepEqual(on.signed.challenge, await page.pushChallenge(oldEndpoint, on.token));
  assert.equal(on.signed.allowCredentials.length, 1);           // never the desk key

  const off = await alerts("Turn off");
  assert.equal(off.status, "Alerts are off for phone.");
  assert.deepEqual(off.sent("/api/push/off/begin"), { id: oldId });
  assert.deepEqual(off.signed.challenge, await page.pushOffChallenge(oldId, off.token));

  const cancelled = await alerts("Turn on alerts", { cancel: true });
  assert.equal(cancelled.status, "Alerts not turned on: cancelled.");
  assert.equal(cancelled.live, oldEndpoint);                    // the address the host lists still works

  const moved = await alerts("Turn on alerts", { newKey: true });
  assert.deepEqual(moved.sent("/api/push/begin"), { endpoint: newEndpoint });
  assert.match(moved.status, /^Alerts are on/);
  const lost = await alerts("Turn on alerts", { newKey: true, cancel: true });
  for (const x of [moved, lost]) assert.match(x.status, new RegExp(oldId + " no longer gets alerts"));
}

// several requests: the page over a made-up service that answers for what waits, as adapt/approve_gate.py does
const nth = (n) => "q20300102120000-" + String(n).padStart(8, "0");
const touch = (n) => ({ request: nth(n), kind: "touch", tier: "touch", title: "open " + n, own: false });
const ownTouch = (n) => ({ ...touch(n), own: true });            // e.g. the subject door is root_service
const windowItem = (n) => ({ ...touch(n), tier: "window", own: true });
const windowOpen = (n) => ({ ...touch(n), kind: "window-open", tier: null });
const many = (n) => Array.from({ length: n }, (_, i) => touch(i + 1));
const pendingOf = (waits) => ({ v: 1, ok: true, pending: waits.map(({ own, ...row }) => row),
                                batch: waits.filter((w) => !w.own).map((w) => w.request).slice(0, 20) });
async function openPage(waits, url, lost = false) {
  const [path, hash] = url.split("#");
  const e = env({ "/api/pending": lost ? "throw" : pendingOf(waits),
                  "/api/reviews": { v: 1, ok: true, reviews: waits.map((w) => (
                    { id: w.request, who: "gate", operation: w.title, tier: w.tier || "touch" })) },
                  "/api/begin": ({ request }) => {
                    const w = waits.find((x) => x.request === request);
                    if (w.tier === "window") return { v: 1, ok: false, reason: "not_eligible" };
                    const rec = { ...record, request, subject: { ...record.subject, summary: [w.title] } };
                    return { ...begin, record_b64u: page.b64uEncode(new TextEncoder().encode(JSON.stringify(rec))) };
                  },
                  "/api/finish_batch": (b) => ({ v: 1, ok: true, n: b.requests.length }),
                  "/api/state": { v: 1, ok: true, window: null }, "/api/approvers": { v: 1, approvers },
                  "/api/tiers": { v: 1, ok: true, rows: [] } }, path, hash ? "#" + hash : "");
  new page.Page(e).start();
  for (let i = 0; i < 20; i++) await flush();
  const labels = () => buttons(e.ids.main).map((b) => b.textContent);
  return { e, labels, text: texts(e.ids.main), isList: labels().includes("Cancel all"),
           press: async (label) => {
             buttons(e.ids.main).find((b) => b.textContent === label).click();
             for (let i = 0; i < 20; i++) await flush();
           },
           sent: () => e.calls.find((c) => c[0] === "/api/finish_batch")[1].requests };
}

// home: the button names and covers only what one touch can approve, and the page says what still waits after it
for (const [waits, n, rest] of [
  [[touch(1), ownTouch(2), touch(3)], 2, /1 more still waits after that/],
  [[touch(1), windowItem(2), touch(3)], 2, /1 more still waits after that/],
  [[touch(1), windowItem(2), windowOpen(3)], 2, null],           // the window request in the batch settles the item
  [[...many(20), windowItem(21), windowOpen(22)], 20, /2 more still wait after that/],
  [many(22), 20, /2 more still wait after that/]]) {
  const p = await openPage(waits, "/");
  await p.press(`Approve ${n} with one fingerprint`);
  const [, url] = p.e.calls.at(-1);
  assert.equal(url, "/b#" + pendingOf(waits).batch.join(","));
  if (rest) assert.match(p.text, rest); else assert.doesNotMatch(p.text, /after that/);
  assert.equal(p.labels().filter((l) => l === "Open").length, waits.length);
  const b = await openPage(waits, url);
  await b.press("Approve with your fingerprint");
  assert.equal(b.sent().length, n);
}

// home: when only the batch question is lost, the list still shows, without a batch button
{
  const p = await openPage([touch(1), touch(2)], "/", true);
  assert.equal(p.labels().filter((l) => l === "Open").length, 2);
  assert.ok(!p.labels().some((l) => l.startsWith("Approve")), p.labels());
  assert.equal(p.e.ids.status.textContent, "");
}

// the batch page: a request that needs its own touch is named, not signed
{
  const p = await openPage([touch(1), ownTouch(2)], "/b#" + nth(1) + "," + nth(2));
  assert.match(p.text, /open 2: needs a touch of its own; open it from the list/);
  await p.press("Approve with your fingerprint");
  assert.deepEqual(p.sent(), [nth(1)]);
  const alone = await openPage([ownTouch(2)], "/b#" + nth(2));
  assert.match(alone.text, /needs a touch of its own/);
  assert.deepEqual(alone.labels(), []);
}

// a phone alert: the empty push shows what waits then, and a tap opens what waits at the tap
async function tap(atAlert, atTap) {
  const on = {}, shown = [], opened = [];
  const self = { addEventListener: (n, fn) => { on[n] = fn; }, skipWaiting() {},
                 registration: { showNotification: async (title, o) => { shown.push(o); } },
                 clients: { claim: async () => {}, openWindow: async (u) => { opened.push(u); } } };
  vm.runInNewContext(readFileSync(new URL("../../adapt/static/sw.js", import.meta.url), "utf8"),
    { self, fetch: async () => {
      if (!atAlert) throw new TypeError("offline");
      return { json: async () => pendingOf(atAlert) };
    } });
  let done;
  on.push({ waitUntil: (p) => { done = p; } });
  await done;
  assert.equal(shown.length, 1);
  on.notificationclick({ notification: { data: shown[0].data, close() {} }, waitUntil: (p) => { done = p; } });
  await done;
  assert.equal(opened.length, 1);
  return { body: shown[0].body, ...await openPage(atTap, opened[0]) };
}
{
  const late = await tap([touch(1)], [touch(1), touch(2)]);      // one more arrived between the alert and the tap
  assert.match(late.body, /open 1/);
  assert.ok(!late.isList);
  await late.press("Approve with your fingerprint");
  assert.deepEqual(late.sent(), [nth(1), nth(2)]);

  const own = await tap([touch(1)], [touch(1), ownTouch(2)]);    // the late one needs its own touch: the list
  assert.ok(own.isList);
  assert.match(own.text, /open 2/);

  const settled = await tap([touch(1), windowItem(2), windowOpen(3)], [touch(1), windowItem(2), windowOpen(3)]);
  assert.ok(!settled.isList);
  await settled.press("Approve with your fingerprint");
  assert.deepEqual(settled.sent(), [nth(1), nth(3)]);
  const gone = await tap([touch(1), windowItem(2)], [touch(1), windowItem(2)]);      // no window request any more
  assert.ok(gone.isList);
  assert.match(gone.text, /open 2/);

  assert.ok((await tap(many(20), many(22))).isList);               // more than one batch: the list

  const offline = await tap(null, [touch(1)]);
  assert.match(offline.body, /Open the page/);
  assert.match(offline.text, /open 1/);
}

console.log("test_approve_page: ok");
