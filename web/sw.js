'use strict';

const prefix = 'frp-otp-pwa-';
const cacheName = prefix + '__ASSET_VERSION__';
const offlinePage = '/pwa/offline';
const assets = [
  '/pwa/page.css',
  '/pwa/theme.js',
  '/pwa/totp.js',
  '/pwa/jsqr.min.js',
  '/pwa/qr-import.js',
  '/pwa/page.js',
  '/pwa/manifest.webmanifest',
  '/pwa/icon-192.png',
  '/pwa/icon-512.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(cacheName).then((cache) => cache.addAll([offlinePage, ...assets])));
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const obsolete = (await caches.keys()).filter((name) => name.startsWith(prefix) && name !== cacheName);
    await Promise.all(obsolete.map((name) => caches.delete(name)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin) return;

  const isAuthorizationPage = request.mode === 'navigate' && ['/', '/knock'].includes(url.pathname);
  const fallback = isAuthorizationPage ? offlinePage : assets.find((asset) => url.pathname === asset);
  if (!fallback) return;

  event.respondWith((async () => {
    try {
      return await fetch(request);
    } catch {
      const cache = await caches.open(cacheName);
      return await cache.match(fallback) ?? Response.error();
    }
  })());
});
