// Keeps a copy of the page's own files, for when the server can't be reached.
// Never touches the API: the vault has its own, encrypted, copy.

const CACHE = "obscura-VERSION";
const FILES = [/* FILES */];

addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES.map((f) => new Request(f, { cache: "reload" })))).then(() => skipWaiting()));
});

addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((names) => Promise.all(names.filter((n) => n !== CACHE).map((n) => caches.delete(n)))).then(() => clients.claim()),
  );
});

addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== location.origin || event.request.method !== "GET" || !FILES.includes(url.pathname)) return;
  event.respondWith(
    fetch(event.request, { signal: AbortSignal.timeout(5000) })
      .then((answer) => (answer.ok ? answer : Promise.reject(new Error("unwell"))))
      .catch(async () => (await caches.match(url.pathname, { cacheName: CACHE })) ?? Response.error()),
  );
});
