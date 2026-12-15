"use strict";
// gate0's service worker: a push shows only the risk level and the tool, and for a delayed action when it runs; a click
// opens the panel.
self.addEventListener("push", (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (error) { data = {}; }
  const isDelayed = typeof data.runs_at === "number";
  const title = "gate0 · " + (isDelayed ? "delayed, medium risk" : data.risk_level ? data.risk_level + " risk" : "action waiting");
  const runsAt = isDelayed ? new Date(data.runs_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
  const body = String(data.tool || "an action") + (isDelayed ? " runs at " + runsAt + " unless someone blocks it" : "");
  event.waitUntil(self.registration.showNotification(title, { body: body, tag: isDelayed ? "gate0-delayed" : "gate0-waiting", renotify: true, icon: "/icon.svg" }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((windows) => (windows.length ? windows[0].focus() : self.clients.openWindow("/"))));
});
