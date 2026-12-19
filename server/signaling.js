/**
 * Lightweight SSE-based signaling hub for Option 3D (WebRTC Fast-Path)
 * and live chunk-availability notifications (streaming download while upload is in progress).
 */
export class SignalingHub {
  constructor() {
    this.rooms = new Map(); // dropId -> Set<{ res, role }>
  }

  subscribe(dropId, role, res) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ dropId, role })}\n\n`);

    let peers = this.rooms.get(dropId);
    if (!peers) {
      peers = new Set();
      this.rooms.set(dropId, peers);
    }
    const client = { res, role };
    peers.add(client);

    // Notify existing peers that a new role joined (enables WebRTC offer initiation)
    this.broadcast(dropId, 'peer-joined', { role }, client);

    const keepAlive = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        clearInterval(keepAlive);
      }
    }, 20_000);

    res.on('close', () => {
      clearInterval(keepAlive);
      peers.delete(client);
      if (peers.size === 0) {
        this.rooms.delete(dropId);
      }
    });
  }

  broadcast(dropId, event, payload, excludeClient = null) {
    const peers = this.rooms.get(dropId);
    if (!peers) return;
    const frame = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of peers) {
      if (client === excludeClient) continue;
      try {
        client.res.write(frame);
      } catch {
        peers.delete(client);
      }
    }
  }

  relaySignal(dropId, fromRole, signalPayload) {
    const peers = this.rooms.get(dropId);
    if (!peers) return false;
    const frame = `event: signal\ndata: ${JSON.stringify({ from: fromRole, signal: signalPayload })}\n\n`;
    let delivered = 0;
    for (const client of peers) {
      if (client.role !== fromRole) {
        try {
          client.res.write(frame);
          delivered += 1;
        } catch {
          peers.delete(client);
        }
      }
    }
    return delivered > 0;
  }

  closeRoom(dropId) {
    const peers = this.rooms.get(dropId);
    if (!peers) return;
    for (const client of peers) {
      try {
        client.res.write(`event: expired\ndata: ${JSON.stringify({ dropId })}\n\n`);
        client.res.end();
      } catch {
        // ignore
      }
    }
    this.rooms.delete(dropId);
  }
}
