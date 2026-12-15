// SPDX-License-Identifier: Apache-2.0
// The approval page script (adapt/static/approve.js) in node with a small fake DOM: the challenges, a deny link,
// a lost answer after a signature, batch, and the push opt-in hidden when the page has no push key.
// Run: node tests/js/test_approve_page.mjs
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { webcrypto } from "node:crypto";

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
  assert.equal(page.canonical({ b: 1, a: [true, null, "x"] }), '{"a":[true,null,"x"],"b":1}');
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
  const e = env({ "/api/begin": begin, "/api/finish_batch": { v: 1, ok: true, n: 1 } }, "/b",
                "#q20300102120000-0123abcd");
  new page.Page(e).start();
  for (let i = 0; i < 10; i++) await flush();
  buttons(e.ids.main).find((b) => b.textContent.startsWith("Approve")).click();
  for (let i = 0; i < 10; i++) await flush();
  const fb = e.calls.find((c) => c[0] === "/api/finish_batch")[1];
  assert.deepEqual(fb.requests, ["q20300102120000-0123abcd"]);
  assert.equal(fb.batch[0], page.b64uEncode(await page.recordChallenge(recordB64u)));
}

// home: cards, and no phone alert opt-in without a push key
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
  assert.doesNotMatch(t, /Phone alerts/);
  buttons(e.ids.main).find((b) => b.textContent === "Deny").click();
  assert.deepEqual(e.calls.at(-1), ["assign", "/r/q20300102120000-0123abcd#deny"]);
}

console.log("test_approve_page: ok");
