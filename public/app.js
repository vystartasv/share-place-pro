import {
  FRAME_DATA,
  FRAME_FINAL,
  toBase64Url,
  fromBase64Url,
  generateMasterKeyMaterial,
  encodeSpx1Header,
  deriveSpx1Session,
  encryptSpx1Metadata,
  decryptSpx1Metadata,
  encryptSpx1Frame,
  decryptSpx1Frame,
  hashPinVerifier,
  solvePowChallenge
} from './spx1-stream.js';
import { renderQrSvg } from './qr.js';

const $ = (id) => document.getElementById(id);

let runtimeConfig = { chunkSizeBytes: 2 * 1024 * 1024, presignedStorage: false, requireSenderAuth: false };
let selectedFile = null;
let currentDrop = null;
let claimState = null;

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let val = bytes / 1024;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val.toFixed(1)} ${units[i]}`;
}

function switchTab(mode) {
  const isSend = mode === 'send';
  $('tab-send').classList.toggle('active', isSend);
  $('tab-collect').classList.toggle('active', !isSend);
  $('view-send').classList.toggle('hidden', !isSend);
  $('view-collect').classList.toggle('hidden', isSend);
}

async function registerServiceWorker() {
  if ('serviceWorker' in navigator) {
    try {
      await navigator.serviceWorker.register('/sw.js');
    } catch {
      // Graceful fallback
    }
  }
}

async function init() {
  await registerServiceWorker();
  try {
    const res = await fetch('/api/config');
    if (res.ok) runtimeConfig = await res.json();
  } catch {
    // Keep defaults
  }

  if (runtimeConfig.requireSenderAuth && !localStorage.getItem('sp_sender_token')) {
    $('sender-auth-wrap')?.classList.remove('hidden');
  }

  $('tab-send').addEventListener('click', () => {
    history.replaceState(null, '', '/');
    switchTab('send');
  });
  $('tab-collect').addEventListener('click', () => switchTab('collect'));

  setupSenderUI();
  setupCollectorUI();

  const match = location.pathname.match(/^\/c\/([A-Za-z0-9_-]{8,64})$/);
  if (match) {
    switchTab('collect');
    const keyB64 = location.hash.replace(/^#/, '');
    await loadDropForClaim(match[1], keyB64);
  }
}

function setupSenderUI() {
  const dropzone = $('dropzone');
  const fileInput = $('file-input');

  const pickFile = (file) => {
    if (!file) return;
    selectedFile = file;
    $('selected-file').innerHTML = `<strong>${escapeHtml(file.name)}</strong><span>${formatBytes(file.size)}</span>`;
    $('selected-file').classList.remove('hidden');
    $('btn-upload').disabled = false;
  };

  dropzone.addEventListener('click', () => fileInput.click());
  dropzone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') fileInput.click();
  });
  dropzone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzone.classList.add('dragover');
  });
  dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
  dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('dragover');
    pickFile(e.dataTransfer.files[0]);
  });
  fileInput.addEventListener('change', () => pickFile(fileInput.files[0]));

  $('btn-sender-unlock')?.addEventListener('click', async () => {
    const passcode = $('sender-passcode').value.trim();
    const res = await fetch('/api/auth/sender-token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode })
    });
    if (res.ok) {
      const { token } = await res.json();
      localStorage.setItem('sp_sender_token', token);
      $('sender-auth-wrap').classList.add('hidden');
    } else {
      alert('Invalid sender passcode.');
    }
  });

  $('btn-upload').addEventListener('click', startSpx1Upload);
  $('btn-copy').addEventListener('click', async () => {
    await navigator.clipboard.writeText($('result-url').value);
    $('btn-copy').textContent = 'Copied';
    setTimeout(() => ($('btn-copy').textContent = 'Copy'), 1500);
  });
  $('btn-revoke').addEventListener('click', revokeCurrentDrop);
  $('btn-new-drop').addEventListener('click', resetSender);
}

async function startSpx1Upload() {
  if (!selectedFile) return;

  const chunkSize = runtimeConfig.chunkSizeBytes || 2 * 1024 * 1024;
  const totalChunks = Math.max(1, Math.ceil(selectedFile.size / chunkSize));
  const ttlSeconds = Number($('opt-ttl').value);
  const maxDownloads = Number($('opt-max-dl').value);
  const pin = $('opt-pin').value.trim();

  $('btn-upload').disabled = true;
  $('send-progress').classList.remove('hidden');
  $('send-progress-fill').style.width = '2%';
  $('send-status').textContent = 'Initializing SPX1 encrypted stream...';

  try {
    const masterKey = generateMasterKeyMaterial();
    const headerBytes = encodeSpx1Header({
      chunkSize,
      totalSize: selectedFile.size,
      totalChunks,
      hasPin: Boolean(pin)
    });
    const session = await deriveSpx1Session(masterKey, headerBytes, pin);
    const pinVerifier = await hashPinVerifier(pin);
    const encryptedMeta = await encryptSpx1Metadata(session, {
      name: selectedFile.name,
      type: selectedFile.type || 'application/octet-stream',
      size: selectedFile.size
    });

    const headers = { 'Content-Type': 'application/json' };
    const senderToken = localStorage.getItem('sp_sender_token');
    if (senderToken) headers.Authorization = `Bearer ${senderToken}`;

    const createRes = await fetch('/api/drops', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        spx1Header: toBase64Url(headerBytes),
        encryptedMeta,
        totalChunks,
        totalSize: selectedFile.size,
        chunkSize,
        ttlSeconds,
        maxDownloads,
        pinVerifier
      })
    });
    if (!createRes.ok) {
      const err = await createRes.json().catch(() => ({}));
      throw new Error(err.error || 'Failed to create drop');
    }
    const created = await createRes.json();
    const shareUrl = `${location.origin}/c/${created.id}#${masterKey}`;
    showShareResult(created, shareUrl);

    for (let i = 0; i < totalChunks; i++) {
      const start = i * chunkSize;
      const end = Math.min(selectedFile.size, start + chunkSize);
      const plainBuf = new Uint8Array(await selectedFile.slice(start, end).arrayBuffer());
      const frameType = i === totalChunks - 1 ? FRAME_FINAL : FRAME_DATA;
      const frameBytes = await encryptSpx1Frame(session, frameType, i, plainBuf);

      if (created.presignedStorage) {
        // Direct-to-R2/S3 SigV4 presigned PUT
        const presignRes = await fetch(`/api/drops/${created.id}/chunks/${i}/presign`, {
          method: 'POST',
          headers: { 'X-Upload-Token': created.uploadToken }
        });
        if (!presignRes.ok) throw new Error(`Presign failed for chunk ${i}`);
        const { uploadUrl } = await presignRes.json();

        const putRes = await fetch(uploadUrl, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/octet-stream' },
          body: frameBytes
        });
        if (!putRes.ok) throw new Error(`Direct S3/R2 PUT failed for chunk ${i}`);

        await fetch(`/api/drops/${created.id}/chunks/${i}/ack`, {
          method: 'POST',
          headers: { 'X-Upload-Token': created.uploadToken }
        });
      } else {
        const putRes = await fetch(`/api/drops/${created.id}/chunks/${i}`, {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/octet-stream',
            'X-Upload-Token': created.uploadToken
          },
          body: frameBytes
        });
        if (!putRes.ok) throw new Error(`Chunk ${i} upload failed`);
      }

      const pct = Math.round(((i + 1) / totalChunks) * 100);
      $('send-progress-fill').style.width = `${pct}%`;
      $('send-status').textContent = `Uploaded SPX1 frame ${i + 1} of ${totalChunks} (${pct}%)`;
    }

    $('send-status').textContent = 'SPX1 drop ready. You can close this tab safely.';
  } catch (err) {
    $('send-status').textContent = `Error: ${err.message}`;
    $('btn-upload').disabled = false;
  }
}

function showShareResult(created, shareUrl) {
  if (currentDrop?.sse) currentDrop.sse.close();

  $('qr-container').innerHTML = renderQrSvg(shareUrl);
  $('result-code').textContent = created.shortCode || created.id;
  $('result-url').value = shareUrl;
  $('share-result').classList.remove('hidden');

  if (navigator.share) {
    const btn = $('btn-native-share');
    btn.classList.remove('hidden');
    btn.onclick = () => navigator.share({ title: 'Share Place Drop', url: shareUrl }).catch(() => {});
  }

  const sse = new EventSource(`/api/drops/${created.id}/events?role=sender`);
  sse.addEventListener('peer-joined', () => {
    $('live-peer-status').textContent = 'Receiver connected to this drop.';
  });
  sse.addEventListener('expired', () => {
    $('live-peer-status').textContent = 'Drop burned or expired.';
    sse.close();
  });

  currentDrop = { id: created.id, uploadToken: created.uploadToken, sse };
}

async function revokeCurrentDrop() {
  if (!currentDrop) return;
  await fetch(`/api/drops/${currentDrop.id}`, {
    method: 'DELETE',
    headers: { 'X-Upload-Token': currentDrop.uploadToken }
  });
  $('live-peer-status').textContent = 'Drop permanently deleted from server.';
  currentDrop.sse?.close();
  currentDrop = null;
}

function resetSender() {
  currentDrop?.sse?.close();
  currentDrop = null;
  selectedFile = null;
  $('file-input').value = '';
  $('selected-file').classList.add('hidden');
  $('send-progress').classList.add('hidden');
  $('share-result').classList.add('hidden');
  $('btn-upload').disabled = true;
}

function setupCollectorUI() {
  $('btn-lookup').addEventListener('click', async () => {
    hideCollectError();
    const raw = $('collect-input').value.trim();
    if (!raw) return;

    try {
      if (raw.startsWith('http://') || raw.startsWith('https://')) {
        const u = new URL(raw);
        const m = u.pathname.match(/^\/c\/([A-Za-z0-9_-]{8,64})$/);
        if (m) {
          await loadDropForClaim(m[1], u.hash.replace(/^#/, ''));
          return;
        }
      }
    } catch {
      // treat as short code
    }

    const res = await fetch('/api/codes/resolve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: raw })
    });
    if (!res.ok) {
      showCollectError('Drop code not found or expired.');
      return;
    }
    const { id } = await res.json();
    const keyB64 = $('collect-key-input').value.trim().replace(/^#/, '');
    await loadDropForClaim(id, keyB64);
  });

  $('btn-claim').addEventListener('click', executeClaimAndDownload);
  $('btn-report-abuse')?.addEventListener('click', async () => {
    if (!claimState) return;
    const res = await fetch(`/api/drops/${claimState.id}/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'user_reported_abuse' })
    });
    if (res.ok) {
      $('claim-panel').classList.add('hidden');
      showCollectError('Drop reported and immediately quarantined from server.');
    }
  });
}

async function loadDropForClaim(dropId, keyB64) {
  hideCollectError();
  const res = await fetch(`/api/drops/${dropId}`);
  if (!res.ok) {
    showCollectError('This drop has expired or already been burned.');
    return;
  }
  const dropInfo = await res.json();
  claimState = { id: dropId, keyB64, dropInfo };

  let displayTitle = 'Encrypted SPX1 File';
  if (keyB64 && dropInfo.spx1Header && !dropInfo.requiresPin) {
    try {
      const session = await deriveSpx1Session(keyB64, fromBase64Url(dropInfo.spx1Header), '');
      const meta = await decryptSpx1Metadata(session, dropInfo.encryptedMeta);
      displayTitle = meta.name;
    } catch {
      displayTitle = 'Encrypted File (invalid key fragment)';
    }
  }

  $('claim-meta').innerHTML = `<strong>${escapeHtml(displayTitle)}</strong><span>${formatBytes(dropInfo.totalSize)} · ${dropInfo.downloadsRemaining} left</span>`;
  $('claim-pin-wrap').classList.toggle('hidden', !dropInfo.requiresPin);
  $('code-lookup-panel').classList.add('hidden');
  $('claim-panel').classList.remove('hidden');
}

async function executeClaimAndDownload() {
  if (!claimState) return;
  hideCollectError();

  const { id, keyB64, dropInfo } = claimState;
  if (!keyB64 || !dropInfo.spx1Header) {
    showCollectError('Missing decryption key (#fragment) or SPX1 stream header.');
    return;
  }

  const pin = dropInfo.requiresPin ? $('claim-pin').value.trim() : '';
  $('btn-claim').disabled = true;
  $('collect-progress').classList.remove('hidden');
  $('collect-status').textContent = 'Solving anti-bot challenge...';

  try {
    const powSolution = await solvePowChallenge(
      dropInfo.powChallenge.nonce,
      dropInfo.powChallenge.difficultyBits
    );
    const pinVerifier = await hashPinVerifier(pin);

    const claimRes = await fetch(`/api/drops/${id}/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ powSolution, pinVerifier })
    });
    const claimData = await claimRes.json();
    if (!claimRes.ok) {
      if (claimData.powChallenge) dropInfo.powChallenge = claimData.powChallenge;
      if (claimData.error === 'invalid_pin') {
        throw new Error(`Wrong PIN. ${claimData.attemptsRemaining} attempt(s) remaining before burn.`);
      }
      if (claimData.error === 'locked_out_and_burned') {
        throw new Error('Too many wrong PIN attempts. Drop permanently burned.');
      }
      throw new Error(claimData.error || 'Claim rejected');
    }

    const session = await deriveSpx1Session(keyB64, fromBase64Url(dropInfo.spx1Header), pin);
    const meta = await decryptSpx1Metadata(session, dropInfo.encryptedMeta);

    const swReady = navigator.serviceWorker?.controller;
    if (swReady) {
      await downloadViaServiceWorker(id, claimData.claimToken, dropInfo.totalChunks, session, meta);
    } else {
      await downloadViaBlobFallback(id, claimData.claimToken, dropInfo.totalChunks, session, meta);
    }

    await fetch(`/api/drops/${id}/complete`, {
      method: 'POST',
      headers: { 'X-Claim-Token': claimData.claimToken }
    });

    $('collect-status').textContent = claimData.burnOnComplete
      ? 'Saved! Final download complete — drop burned from server.'
      : `Saved! ${claimData.downloadsRemaining} download(s) remaining.`;
  } catch (err) {
    showCollectError(err.message);
    $('btn-claim').disabled = false;
  }
}

async function downloadViaServiceWorker(dropId, claimToken, totalChunks, session, meta) {
  const streamId = `${dropId}-${Date.now()}`;
  const channel = new MessageChannel();

  const readyPromise = new Promise((resolve) => {
    channel.port1.onmessage = (e) => {
      if (e.data?.type === 'stream-ready') resolve();
    };
  });

  navigator.serviceWorker.controller.postMessage(
    {
      type: 'register-stream',
      streamId,
      filename: meta.name,
      mimeType: meta.type,
      size: meta.size
    },
    [channel.port2]
  );

  await readyPromise;

  const iframe = document.createElement('iframe');
  iframe.style.display = 'none';
  iframe.src = `/_sw_download/${streamId}`;
  document.body.appendChild(iframe);

  try {
    for (let i = 0; i < totalChunks; i++) {
      const frame = await fetchChunkWithRetry(dropId, i, claimToken);
      const expectedType = i === totalChunks - 1 ? FRAME_FINAL : FRAME_DATA;
      const { plaintext } = await decryptSpx1Frame(session, frame, expectedType, i);
      channel.port1.postMessage({ type: 'chunk', buffer: plaintext.buffer }, [plaintext.buffer]);
      const pct = Math.round(((i + 1) / totalChunks) * 100);
      $('collect-progress-fill').style.width = `${pct}%`;
      $('collect-status').textContent = `Streaming SPX1 frame ${i + 1} of ${totalChunks} (${pct}%)`;
    }
    channel.port1.postMessage({ type: 'close' });
  } catch (err) {
    channel.port1.postMessage({ type: 'abort', reason: err.message });
    throw err;
  } finally {
    setTimeout(() => iframe.remove(), 10_000);
  }
}

async function downloadViaBlobFallback(dropId, claimToken, totalChunks, session, meta) {
  const parts = [];
  for (let i = 0; i < totalChunks; i++) {
    const frame = await fetchChunkWithRetry(dropId, i, claimToken);
    const expectedType = i === totalChunks - 1 ? FRAME_FINAL : FRAME_DATA;
    const { plaintext } = await decryptSpx1Frame(session, frame, expectedType, i);
    parts.push(plaintext);
    const pct = Math.round(((i + 1) / totalChunks) * 100);
    $('collect-progress-fill').style.width = `${pct}%`;
    $('collect-status').textContent = `Decrypting SPX1 frame ${i + 1} of ${totalChunks} (${pct}%)`;
  }
  const blob = new Blob(parts, { type: meta.type || 'application/octet-stream' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = meta.name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30_000);
}

async function fetchChunkWithRetry(dropId, index, claimToken, maxWaitMs = 30_000) {
  const start = Date.now();
  while (Date.now() - start < maxWaitMs) {
    const res = await fetch(`/api/drops/${dropId}/chunks/${index}`, {
      headers: { 'X-Claim-Token': claimToken }
    });
    if (res.ok) return new Uint8Array(await res.arrayBuffer());
    if (res.status === 404) {
      await new Promise((r) => setTimeout(r, 400));
      continue;
    }
    throw new Error(`Failed to fetch chunk ${index} (HTTP ${res.status})`);
  }
  throw new Error(`Timed out waiting for chunk ${index}`);
}

function showCollectError(msg) {
  $('collect-error').textContent = msg;
  $('collect-error').classList.remove('hidden');
}

function hideCollectError() {
  $('collect-error').classList.add('hidden');
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

init();
