// SPDX-License-Identifier: Apache-2.0
// The approval app serves current state directly; nothing is cached.
"use strict";

self.addEventListener("install", function () { self.skipWaiting(); });
self.addEventListener("activate", function (e) { e.waitUntil(self.clients.claim()); });

function waiting() {
  return fetch("/api/pending", {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}",
                                credentials: "same-origin"})
    .then(function (r) { return r.json(); })
    .then(function (a) { return a && a.ok === true ? a : null; })
    .catch(function () { return null; });
}
