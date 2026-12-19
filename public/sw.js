/**
 * Option 3A: Service Worker Streaming Download & PWA Share Target Handler
 *
 * Allows decrypted file chunks to stream directly from app.js -> MessagePort ->
 * browser download manager without buffering multi-GB files in tab memory.
 */

const activeStreams = new Map();

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('message', (event) => {
  const data = event.data || {};
  if (data.type === 'register-stream' && data.streamId && event.ports[0]) {
    const port = event.ports[0];
    const stream = new ReadableStream({
      start(controller) {
        port.onmessage = (msgEvent) => {
          const msg = msgEvent.data;
          if (msg.type === 'chunk') {
            controller.enqueue(new Uint8Array(msg.buffer));
          } else if (msg.type === 'close') {
            controller.close();
          } else if (msg.type === 'abort') {
            controller.error(new Error(msg.reason || 'aborted'));
          }
        };
      }
    });

    activeStreams.set(data.streamId, {
      stream,
      filename: data.filename || 'download.bin',
      mimeType: data.mimeType || 'application/octet-stream',
      size: data.size || null
    });

    port.postMessage({ type: 'stream-ready', streamId: data.streamId });
  }
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);

  // Intercept virtual download URLs created by register-stream
  if (url.pathname.startsWith('/_sw_download/')) {
    const streamId = url.pathname.slice('/_sw_download/'.length);
    const entry = activeStreams.get(streamId);
    if (!entry) return;
    activeStreams.delete(streamId);

    const safeName = entry.filename.replace(/["\\\r\n]/g, '_');
    const headers = new Headers({
      'Content-Type': entry.mimeType,
      'Content-Disposition': `attachment; filename="${safeName}"; filename*=UTF-8''${encodeURIComponent(entry.filename)}`,
      'Cache-Control': 'no-store'
    });
    if (entry.size) {
      headers.set('Content-Length', String(entry.size));
    }
    event.respondWith(new Response(entry.stream, { headers }));
  }
});
