// SPDX-License-Identifier: Apache-2.0
// The approval page (docs/approve.md, The approval page). Talks only to its own origin. It never decides anything:
// it shows the record the service began, signs exactly those bytes' challenge with a passkey, and relays the answer;
// the approval service and the root executor verify everything again.
"use strict";

var APPROVE_PREFIX = "item17-approve/v2\n";
var BATCH_PREFIX = "item17-approve-batch/v1\n";
var DENY_PREFIX = "item17-deny/v1\n";
var ENROLL_PREFIX = "item17-approve-enroll/v1\n";
var PUSH_PREFIX = "item17-approve-push/v1\n";
var REQUEST_RE = /^q[0-9]{14}-[0-9a-f]{8}$/;
var TOKEN_RE = /^[A-Za-z0-9_-]{22}$/;
var LABEL_RE = /^[a-z0-9-]{1,32}$/;
var BATCH_MAX = 20;
var BUTTON_TEXT = "Approve with your fingerprint";

function noAnswerText(host) {
  return "No answer from " + host + ". Nothing is shown as approved or denied yet; reload to see the request's state.";
}

// ---------------------------------------------------------------- bytes

function utf8(s) { return new TextEncoder().encode(s); }

function concat(parts) {
  var n = 0, i, out, at = 0;
  for (i = 0; i < parts.length; i++) n += parts[i].length;
  out = new Uint8Array(n);
  for (i = 0; i < parts.length; i++) { out.set(parts[i], at); at += parts[i].length; }
  return out;
}

function b64uEncode(bytes) {
  var s = "", i;
  bytes = new Uint8Array(bytes);
  for (i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uDecode(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("bad base64url");
  var b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  var out = new Uint8Array(b.length), i;
  for (i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
}

function hex(bytes) {
  return Array.prototype.map.call(new Uint8Array(bytes), function (x) { return ("0" + x.toString(16)).slice(-2); })
    .join("");
}

function sha256(bytes) {
  return crypto.subtle.digest("SHA-256", bytes).then(function (d) { return new Uint8Array(d); });
}

// Canonical JSON as the service writes it: keys sorted by code point, no spaces, integers only (the push opt-in).
function canonical(x) {
  if (x === null || typeof x === "boolean" || typeof x === "number") return JSON.stringify(x);
  if (typeof x === "string") return JSON.stringify(x);
  if (Array.isArray(x)) return "[" + x.map(canonical).join(",") + "]";
  return "{" + Object.keys(x).sort().map(function (k) { return JSON.stringify(k) + ":" + canonical(x[k]); })
    .join(",") + "}";
}

// The record's challenge is computed over the exact bytes the service sent: the page never re-encodes a record.
function recordChallenge(recordB64u) { return sha256(concat([utf8(APPROVE_PREFIX), b64uDecode(recordB64u)])); }
function denyChallenge(recordB64u) { return sha256(concat([utf8(DENY_PREFIX), b64uDecode(recordB64u)])); }
function batchChallenge(challenges) { return sha256(concat([utf8(BATCH_PREFIX)].concat(challenges))); }
function enrollChallenge(token) { return sha256(utf8(ENROLL_PREFIX + token)); }
function pushChallenge(fields) { return sha256(utf8(PUSH_PREFIX + canonical(fields))); }

function parseRecord(recordB64u) { return JSON.parse(new TextDecoder().decode(b64uDecode(recordB64u))); }

function assertionBody(cred) {
  var r = cred.response;
  return {credential_id: b64uEncode(cred.rawId), authenticator_data: b64uEncode(r.authenticatorData),
          client_data_json: b64uEncode(r.clientDataJSON), signature: b64uEncode(r.signature),
          user_handle: r.userHandle && r.userHandle.byteLength ? b64uEncode(r.userHandle) : null};
}

// The credentials a page passkey may use: never the desk key (it signs through the touch service only).
function allowList(approvers) {
  return ((approvers && approvers.credentials) || []).filter(function (c) { return c.kind !== "desk"; })
    .map(function (c) { return {type: "public-key", id: b64uDecode(c.id)}; });
}

// What a record says, in lines, from its own fields (the service composed them; the page only shows them).
function describe(rec) {
  var s = rec.subject || {}, lines = [];
  if (rec.kind === "touch") {
    lines.push("Action: " + (s.actions || [s.action]).join(", "));
    lines.push("Door: " + s.door);
    (s.summary || []).forEach(function (l) { lines.push(l); });
    lines.push("Arguments SHA-256: " + s.args_sha256);
  } else if (rec.kind === "window-open") {
    lines.push("Open the approval window for " + Math.round(s.window_s / 3600) + " hours");
  } else if (rec.kind === "tier-change") {
    lines.push("Loosen " + s.row + ": " + s.from + " to " + s.to);
  } else if (rec.kind === "key-add") {
    lines.push("Add key " + s.label + ", fingerprint " + String(s.spki_sha256).slice(0, 8));
  } else if (rec.kind === "key-remove") {
    lines.push("Remove the key " + rec.target_credential);
  } else if (rec.kind === "sas-on") {
    lines.push(s.text);
  } else {
    lines.push("Kind " + rec.kind);
  }
  lines.push("Request " + rec.request + " on " + rec.host + ", valid until " +
             new Date(rec.not_after * 1000).toLocaleTimeString());
  return lines;
}

function batchIds(hash) {
  var ids = String(hash || "").replace(/^#/, "").split(",").filter(function (x) { return REQUEST_RE.test(x); });
  return ids.filter(function (x, i) { return ids.indexOf(x) === i; }).slice(0, BATCH_MAX);
}

// ---------------------------------------------------------------- the page

function Page(env) {
  this.env = env;
  this.doc = env.document;
  var m = this.doc.querySelector('meta[name="item17-host"]');
  this.host = (m && m.getAttribute("content")) || "this machine";
  this.rpId = env.location.hostname;
}

Page.prototype.el = function (tag, text, cls) {
  var e = this.doc.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = text;
  if (cls) e.className = cls;
  return e;
};

Page.prototype.main = function () { return this.doc.getElementById("main"); };

Page.prototype.clear = function () {
  var m = this.main();
  while (m.firstChild) m.removeChild(m.firstChild);
  return m;
};

Page.prototype.status = function (text, cls) {
  var st = this.doc.getElementById("status");
  st.textContent = text || "";
  st.className = cls || "";
  return st;
};

Page.prototype.button = function (text, fn, cls) {
  var b = this.el("button", text, cls), self = this;
  b.type = "button";
  b.addEventListener("click", function () { fn.call(self, b); });
  return b;
};

Page.prototype.api = function (path, body) {
  var opts = body === undefined ? {method: "GET"} :
    {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)};
  opts.credentials = "same-origin";
  return this.env.fetch(path, opts).then(function (r) {
    return r.json().catch(function () { return {}; }).then(function (j) { j.httpStatus = r.status; return j; });
  });
};

Page.prototype.refusal = function (a) {
  return a.reason || a.error || ("HTTP " + a.httpStatus);
};

Page.prototype.start = function () {
  var path = this.env.location.pathname, hash = this.env.location.hash;
  this.doc.getElementById("host").textContent = this.host;
  this.status("");
  if (REQUEST_RE.test(path.slice(3)) && path.indexOf("/r/") === 0) return this.request(path.slice(3), hash === "#deny");
  if (path === "/b") return this.batch(batchIds(hash));
  if (path.indexOf("/e/") === 0 && TOKEN_RE.test(path.slice(3))) return this.enroll(path.slice(3));
  return this.showHome();
};

// ---- one request

Page.prototype.request = function (rid, denyOnly) {
  var self = this, m = this.clear();
  return this.api("/api/begin", {request: rid}).then(function (a) {
    if (!a.record_b64u) {
      m.appendChild(self.el("p", "This request cannot be signed now: " + self.refusal(a) + ".", "bad"));
      return self.showState(rid);
    }
    var rec = parseRecord(a.record_b64u), sec = self.el("section");
    if (rec.request !== rid) throw new Error("the service began another request");
    sec.appendChild(self.el("h2", denyOnly ? "Deny this request" : (a.gate && a.gate.title) || "Approve"));
    describe(rec).forEach(function (l) { sec.appendChild(self.el("p", l, "mono")); });
    if (a.gate && a.gate.row) sec.appendChild(self.el("p", "Row: " + a.gate.row.action + ". " + a.gate.row.what));
    m.appendChild(sec);
    var allow = allowList(a.approvers);
    if (!denyOnly) {
      var approve = self.button(BUTTON_TEXT, function (b) { self.sign(b, rid, a.record_b64u, allow, false); },
                                "primary");
      sec.appendChild(approve);
    }
    sec.appendChild(self.button(denyOnly ? "Deny with your fingerprint" : "Deny",
                                function (b) { self.sign(b, rid, a.record_b64u, allow, true); }, "danger"));
    sec.appendChild(self.button("Cancel (no key)", function (b) { self.cancel(b, [rid]); }));
  }).catch(function (e) { self.status("The page failed: " + e.message, "bad"); });
};

Page.prototype.getAssertion = function (challenge, allow) {
  return this.env.navigator.credentials.get({publicKey: {challenge: challenge, rpId: this.rpId,
    allowCredentials: allow, userVerification: "required", timeout: 120000}});
};

Page.prototype.sign = function (button, rid, recordB64u, allow, deny) {
  var self = this;
  button.disabled = true;
  return (deny ? denyChallenge(recordB64u) : recordChallenge(recordB64u)).then(function (ch) {
    return self.getAssertion(ch, allow);
  }).then(function (cred) {
    var progress = self.status("Received. Verifying on " + self.host + ".");
    return self.api(deny ? "/api/deny" : "/api/finish", {request: rid, assertion: assertionBody(cred)})
      .then(function (a) {
        if (a.ok !== true) {
          button.disabled = false;
          return self.status((deny ? "Not denied: " : "Not approved: ") + self.refusal(a) + ".", "bad");
        }
        return deny ? self.status("Denied.", "ok") : self.waitResult(rid);
      }, function () {
        progress.textContent = noAnswerText(self.host);
        button.disabled = false;
      });
  }).catch(function (e) {
    button.disabled = false;
    self.status("No signature: " + (e && e.name || "cancelled") + ".", "bad");
  });
};

// After a finish the service delivers the envelope to the executor; ask until it has an answer.
Page.prototype.waitResult = function (rid, tries) {
  var self = this;
  tries = tries || 0;
  return this.api("/api/status/" + rid).then(function (a) {
    if (a.state === "sending" && tries < 60) {
      return new Promise(function (ok) { self.env.setTimeout(ok, 1000); })
        .then(function () { return self.waitResult(rid, tries + 1); });
    }
    if (a.state === "ok") return self.status("Approved: " + (a.line || "done") + ".", "ok");
    if (a.state === "sending") return self.status(noAnswerText(self.host), "bad");
    return self.status("Not approved: " + (a.reason || a.state || self.refusal(a)) + ".", "bad");
  }, function () { self.status(noAnswerText(self.host), "bad"); });
};

Page.prototype.showState = function (rid) {
  var self = this;
  return this.api("/api/status/" + rid).then(function (a) {
    if (a.state) self.main().appendChild(self.el("p", "State: " + (a.state === "ok" ? "approved" : a.state) +
                                                  (a.reason ? " (" + a.reason + ")" : "")));
  });
};

Page.prototype.cancel = function (button, rids) {
  var self = this;
  button.disabled = true;
  var call = rids.length === 1 ? this.api("/api/cancel", {request: rids[0]}) :
    this.api("/api/cancel/all", {requests: rids});
  return call.then(function (a) {
    if (a.ok === true) return self.status("Cancelled.", "ok");
    button.disabled = false;
    self.status(a.error === "operator_device_only" ? "Cancel works only from a listed operator device." :
                "Not cancelled: " + self.refusal(a) + ".", "bad");
  }, function () { button.disabled = false; self.status(noAnswerText(self.host), "bad"); });
};

// ---- one touch for several

Page.prototype.batch = function (ids) {
  var self = this, m = this.clear(), recs = [];
  if (!ids.length) return this.showHome();
  var sec = this.el("section");
  sec.appendChild(this.el("h2", "Approve " + ids.length + " with one fingerprint"));
  m.appendChild(sec);
  return ids.reduce(function (p, rid) {
    return p.then(function () {
      return self.api("/api/begin", {request: rid}).then(function (a) {
        if (!a.record_b64u) {
          sec.appendChild(self.el("p", rid + ": " + self.refusal(a), "bad"));
          return;
        }
        var rec = parseRecord(a.record_b64u);
        if (rec.request !== rid) throw new Error("the service began another request");
        recs.push({rid: rid, b64u: a.record_b64u, approvers: a.approvers});
        describe(rec).forEach(function (l) { sec.appendChild(self.el("p", l, "mono")); });
      });
    });
  }, Promise.resolve()).then(function () {
    if (!recs.length) return;
    var big = self.button(BUTTON_TEXT, function (b) { self.signBatch(b, recs); }, "primary");
    sec.appendChild(big);
  }).catch(function (e) { self.status("The page failed: " + e.message, "bad"); });
};

Page.prototype.signBatch = function (button, recs) {
  var self = this, chals;
  button.disabled = true;
  return Promise.all(recs.map(function (r) { return recordChallenge(r.b64u); })).then(function (cs) {
    chals = cs;
    return batchChallenge(cs);
  }).then(function (ch) { return self.getAssertion(ch, allowList(recs[0].approvers)); }).then(function (cred) {
    var progress = self.status("Received. Verifying on " + self.host + ".");
    return self.api("/api/finish_batch", {requests: recs.map(function (r) { return r.rid; }),
                                          batch: chals.map(b64uEncode), assertion: assertionBody(cred)})
      .then(function (a) {
        if (a.ok !== true) {
          button.disabled = false;
          return self.status("Not approved: " + self.refusal(a) + ".", "bad");
        }
        return self.status("Sent " + a.n + " approvals. Each is verified on " + self.host + ".", "ok");
      }, function () {
        progress.textContent = noAnswerText(self.host);
        button.disabled = false;
      });
  }).catch(function (e) {
    button.disabled = false;
    self.status("No signature: " + (e && e.name || "cancelled") + ".", "bad");
  });
};

// ---- the home page

Page.prototype.showHome = function () {
  var self = this, m = this.clear();
  var waiting = this.el("section"), win = this.el("section"), keys = this.el("section"), tiers = this.el("section"),
      phone = this.el("section");
  [waiting, win, keys, tiers, phone].forEach(function (s) { m.appendChild(s); });
  return Promise.all([this.homeWaiting(waiting), this.homeWindow(win), this.homeKeys(keys), this.homeTiers(tiers),
                      this.homePhone(phone)]).catch(function (e) { self.status("The page failed: " + e.message, "bad"); });
};

Page.prototype.homeWaiting = function (sec) {
  var self = this;
  sec.appendChild(this.el("h2", "Waiting"));
  return this.api("/api/reviews", {}).then(function (a) {
    var cards = a.reviews || [];
    if (a.ok !== true) return sec.appendChild(self.el("p", "Not available: " + self.refusal(a), "bad"));
    if (!cards.length) return sec.appendChild(self.el("p", "Nothing waits for a touch."));
    cards.forEach(function (c) {
      var d = self.el("div", null, "card");
      d.appendChild(self.el("div", c.who + " asks (" + c.tier + ")", "who"));
      d.appendChild(self.el("div", c.operation, "mono"));
      d.appendChild(self.button("Open", function () { self.env.location.assign("/r/" + c.id); }, "primary"));
      d.appendChild(self.button("Deny", function () { self.env.location.assign("/r/" + c.id + "#deny"); }));
      d.appendChild(self.button("Cancel", function (b) { self.cancel(b, [c.id]); }));
      sec.appendChild(d);
    });
    if (cards.length > 1) {
      sec.appendChild(self.button("Approve all with one fingerprint", function () {
        self.env.location.assign("/b#" + cards.map(function (c) { return c.id; }).join(","));
      }));
      sec.appendChild(self.button("Cancel all", function (b) {
        self.cancel(b, cards.map(function (c) { return c.id; }));
      }));
    }
  });
};

Page.prototype.homeWindow = function (sec) {
  var self = this;
  sec.appendChild(this.el("h2", "Window"));
  return this.api("/api/state", {}).then(function (a) {
    if (a.ok !== true) return sec.appendChild(self.el("p", "Not available: " + self.refusal(a), "bad"));
    sec.appendChild(self.el("p", a.window ? "Open until " + new Date(a.window.not_after * 1000).toLocaleTimeString() :
                                            "Closed."));
    if (!a.window) {
      sec.appendChild(self.button("Open the window", function (b) {
        b.disabled = true;
        self.api("/api/window/begin", {}).then(function (w) {
          if (w.request) return self.env.location.assign("/r/" + w.request);
          b.disabled = false;
          self.status(w.window_until ? "The window is open." : "Not opened: " + self.refusal(w) + ".");
        });
      }));
    }
    sec.appendChild(self.button("Lock up", function (b) {
      b.disabled = true;
      self.api("/api/lock_up", {}).then(function (l) {
        self.status(l.ok === true ? "Locked up: the window is closed and approvals are revoked." :
                    "Lock up failed: " + self.refusal(l) + ".", l.ok === true ? "ok" : "bad");
        b.disabled = false;
      });
    }, "danger"));
  });
};

Page.prototype.homeKeys = function (sec) {
  var self = this;
  sec.appendChild(this.el("h2", "Keys"));
  return this.api("/api/approvers").then(function (a) {
    ((a.approvers && a.approvers.credentials) || []).forEach(function (c) {
      var d = self.el("div", null, "card");
      d.appendChild(self.el("span", c.label + " (" + c.kind + ") "));
      d.appendChild(self.button("Remove", function (b) {
        b.disabled = true;
        self.api("/api/key/remove/begin", {credential_id: c.id}).then(function (r) {
          if (r.request) return self.env.location.assign("/r/" + r.request);
          b.disabled = false;
          self.status("Not removed: " + self.refusal(r) + ".", "bad");
        });
      }));
      sec.appendChild(d);
    });
    var label = self.el("input");
    label.placeholder = "label, e.g. phone";
    sec.appendChild(label);
    sec.appendChild(self.button("Add a passkey", function (b) { self.addKey(b, label.value.trim()); }));
  });
};

Page.prototype.createKey = function (token, label) {
  var self = this;
  return enrollChallenge(token).then(function (ch) {
    var user = new Uint8Array(16);
    crypto.getRandomValues(user);
    return self.env.navigator.credentials.create({publicKey: {
      challenge: ch, rp: {id: self.rpId, name: "Approvals"},
      user: {id: user, name: label, displayName: label},
      pubKeyCredParams: [{type: "public-key", alg: -7}, {type: "public-key", alg: -8}],
      authenticatorSelection: {userVerification: "required", residentKey: "preferred"},
      attestation: "none", timeout: 120000}});
  }).then(function (cred) {
    return sha256(new Uint8Array(cred.response.getPublicKey())).then(function (h) {
      return {cred: cred, fp8: hex(h).slice(0, 8)};
    });
  });
};

Page.prototype.addKey = function (button, label) {
  var self = this;
  if (!LABEL_RE.test(label)) return this.status("A label is lower-case letters, digits and dashes.", "bad");
  button.disabled = true;
  return this.api("/api/key/add/start", {label: label}).then(function (s) {
    if (!s.token) throw new Error(self.refusal(s));
    return self.createKey(s.token, label).then(function (k) {
      var r = k.cred.response;
      return self.api("/api/key/add/attest", {token: s.token, credential_id: b64uEncode(k.cred.rawId),
        attestation_object: b64uEncode(r.attestationObject), client_data_json: b64uEncode(r.clientDataJSON)})
        .then(function (a) {
          if (!a.request) throw new Error(self.refusal(a));
          self.status("New key " + k.fp8 + ". Approve it with another key.", "ok");
          self.env.location.assign("/r/" + a.request);
        });
    });
  }).catch(function (e) {
    button.disabled = false;
    self.status("No key added: " + (e && (e.message || e.name)) + ".", "bad");
  });
};

Page.prototype.homeTiers = function (sec) {
  var self = this;
  sec.appendChild(this.el("h2", "Tiers"));
  return this.api("/api/tiers").then(function (a) {
    if (!a.rows) return sec.appendChild(self.el("p", "Not available: " + self.refusal(a), "bad"));
    var t = self.el("table");
    a.rows.forEach(function (r) {
      var tr = self.el("tr"), what = self.el("td"), pick = self.el("td"), sel = self.el("select");
      what.appendChild(self.el("div", r.action));
      what.appendChild(self.el("div", r.what, "who"));
      ["free", "window", "touch"].forEach(function (x) {
        var o = self.el("option", x);
        o.value = x;
        o.selected = x === r.tier;
        sel.appendChild(o);
      });
      sel.disabled = !!r.fixed;
      sel.addEventListener("change", function () {
        sel.disabled = true;
        self.api("/api/tier/begin", {v: 2, row: r.id, from: r.tier, to: sel.value}).then(function (c) {
          if (c.request) return self.env.location.assign("/r/" + c.request);
          sel.disabled = false;
          if (c.ok === true) { r.tier = sel.value; return self.status(c.line || "Changed.", "ok"); }
          sel.value = r.tier;
          self.status("Not changed: " + self.refusal(c) + ".", "bad");
        });
      });
      pick.appendChild(sel);
      tr.appendChild(what);
      tr.appendChild(pick);
      t.appendChild(tr);
    });
    sec.appendChild(t);
  });
};

// ---- phone alerts (the opt-in is signed with this phone's own passkey)

Page.prototype.homePhone = function (sec) {
  var self = this, nav = this.env.navigator;
  return this.api("/api/push/key").then(function (k) {
    if (!k.vapid_public || !nav.serviceWorker || !self.env.PushManager) return;   // not set up here: no opt-in
    sec.appendChild(self.el("h2", "Phone alerts"));
    sec.appendChild(self.el("p", "When something waits for a touch, " + self.host + " rings this phone. " +
                                 "The alert carries nothing: the page shows what waits."));
    sec.appendChild(self.button("Turn on", function (b) { self.pushOn(b, k.vapid_public); }));
  });
};

Page.prototype.pushOn = function (button, vapid) {
  var self = this, nav = this.env.navigator, sub, token;
  button.disabled = true;
  return this.env.Notification.requestPermission().then(function (p) {
    if (p !== "granted") throw new Error("notifications not allowed");
    return nav.serviceWorker.ready;
  }).then(function (reg) {
    return reg.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: b64uDecode(vapid)});
  }).then(function (s) {
    sub = s.toJSON();
    var body = {endpoint: sub.endpoint, p256dh: sub.keys.p256dh, auth: sub.keys.auth};
    return self.api("/api/push/begin", body);
  }).then(function (a) {
    if (!a.token) throw new Error(self.refusal(a));
    token = a.token;
    return Promise.all([pushChallenge({endpoint: sub.endpoint, token: token, p256dh: sub.keys.p256dh,
                                       auth: sub.keys.auth}), self.api("/api/approvers")]);
  }).then(function (both) {
    return self.getAssertion(both[0], allowList(both[1].approvers));
  }).then(function (cred) {
    return self.api("/api/push/finish", {token: token, assertion: assertionBody(cred)});
  }).then(function (a) {
    if (a.ok !== true) throw new Error(self.refusal(a));
    self.status("Phone alerts are on.", "ok");
  }).catch(function (e) {
    button.disabled = false;
    self.status("Phone alerts not turned on: " + (e && (e.message || e.name)) + ".", "bad");
  });
};

// ---- the first key (tools/approve-enroll LABEL at the terminal opened this link)

Page.prototype.enroll = function (token) {
  var self = this, m = this.clear(), sec = this.el("section");
  sec.appendChild(this.el("h2", "Enrol this phone's passkey"));
  sec.appendChild(this.el("p", "Create the passkey, then type the fingerprint shown here at the terminal."));
  sec.appendChild(this.button("Create the passkey", function (b) {
    b.disabled = true;
    self.createKey(token, "first-key").then(function (k) {
      var r = k.cred.response;
      return self.api("/api/enroll/finish", {token: token, credential_id: b64uEncode(k.cred.rawId),
        attestation_object: b64uEncode(r.attestationObject), client_data_json: b64uEncode(r.clientDataJSON),
        transports: r.getTransports ? r.getTransports().slice(0, 8) : []}).then(function (a) {
          if (a.ok !== true) throw new Error(self.refusal(a));
          sec.appendChild(self.el("p", "Fingerprint: " + k.fp8, "mono"));
        });
    }).catch(function (e) {
      b.disabled = false;
      self.status("Not enrolled: " + (e && (e.message || e.name)) + ".", "bad");
    });
  }, "primary"));
  m.appendChild(sec);
};

function boot(env) {
  var page = new Page(env);
  if (env.navigator.serviceWorker) env.navigator.serviceWorker.register("/sw.js", {scope: "/"}).catch(function () {});
  env.addEventListener("hashchange", function () { page.start(); });
  page.start();
  return page;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {APPROVE_PREFIX: APPROVE_PREFIX, BATCH_PREFIX: BATCH_PREFIX, DENY_PREFIX: DENY_PREFIX,
                    PUSH_PREFIX: PUSH_PREFIX, ENROLL_PREFIX: ENROLL_PREFIX, Page: Page, boot: boot,
                    b64uEncode: b64uEncode, b64uDecode: b64uDecode, canonical: canonical, describe: describe,
                    batchIds: batchIds, allowList: allowList, recordChallenge: recordChallenge,
                    denyChallenge: denyChallenge, batchChallenge: batchChallenge, enrollChallenge: enrollChallenge,
                    pushChallenge: pushChallenge, noAnswerText: noAnswerText};
} else if (typeof window !== "undefined") {
  window.addEventListener("DOMContentLoaded", function () { boot(window); });
}
