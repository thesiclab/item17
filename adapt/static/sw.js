// SPDX-License-Identifier: Apache-2.0
// The approval app's service worker (docs/approve.md). A push carries no payload: the worker asks the page's own
// origin what waits and shows one alert; tapping it opens the batch view. Nothing here can approve anything.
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
    var items = (a && a.pending) || [], ids = (a && a.batch) || [];
    var body = items.length ? items.slice(0, 4).map(function (x) { return x.title; }).join("\n") +
      (items.length > 4 ? "\n+" + (items.length - 4) + " more" : "") : "Open the page to see what waits.";
    return self.registration.showNotification("Approval needed", {body: body, tag: "approval",
      renotify: true, requireInteraction: true, data: {ids: ids}, icon: "/static/icon-192.png"});
  }));
});

self.addEventListener("notificationclick", function (e) {
  var ids = (e.notification.data && e.notification.data.ids) || [];
  var url = ids.length ? "/b#" + ids.join(",") : "/";
  e.notification.close();
  e.waitUntil(self.clients.matchAll({type: "window", includeUncontrolled: true}).then(function (list) {
    for (var i = 0; i < list.length; i++) {
      if ("navigate" in list[i]) return list[i].navigate(url).then(function (c) { return c && c.focus(); });
    }
    return self.clients.openWindow(url);
  }));
});
