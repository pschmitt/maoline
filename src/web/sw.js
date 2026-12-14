// maoline's service worker: it makes the dashboard installable and shows a
// short notice instead of the browser's error page when the server cannot be
// reached. It caches nothing: the dashboard is only useful live.
"use strict";

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

const OFFLINE = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>maoline</title>
<style>body{margin:0;display:grid;place-items:center;min-height:100vh;background:#15120f;color:#eee6dc;
font:15px/1.5 system-ui,sans-serif;text-align:center;padding:20px}button{font:inherit;padding:8px 16px;
border-radius:6px;border:1px solid #c4161c;background:#c4161c;color:#fff}</style></head>
<body><div><p>maoline cannot be reached.</p><button onclick="location.reload()">Retry</button></div></body></html>`;

self.addEventListener("fetch", (e) => {
  if (e.request.mode !== "navigate") return;
  e.respondWith(fetch(e.request).catch(() =>
    new Response(OFFLINE, {headers: {"Content-Type": "text/html; charset=utf-8"}})));
});
