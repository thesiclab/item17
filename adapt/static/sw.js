// SPDX-License-Identifier: Apache-2.0
// The approval app's service worker (docs/approve.md, Phone alerts); nothing is cached. A push carries nothing: the
// worker asks the page what waits and shows one alert. A tap opens /b at once, because Chrome lets a tap open a page
// only for a short time; that page then asks what waits by now (openBatch in approve.js). It cannot approve.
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

self.addEventListener("push", function (e) {
  e.waitUntil(waiting().then(function (a) {
    var titles = a ? a.pending.map(function (x) { return x.title; }) : [];
    var body = !a ? "Open the page to see what waits." : !titles.length ? "Nothing waits any more." :
      titles.slice(0, 4).join("\n") + (titles.length > 4 ? "\n+" + (titles.length - 4) + " more" : "");
    return self.registration.showNotification("Approval needed", {body: body, tag: "approval", renotify: true,
      requireInteraction: true, icon: "/static/icon-192.png"});
  }));
});

self.addEventListener("notificationclick", function (e) {
  e.notification.close();
  e.waitUntil(self.clients.openWindow("/b"));
});
