import net from 'node:net';
import tls from 'node:tls';

/**
 * Minimal, zero-dependency Redis RESP2 TCP/TLS client for Node 18+.
 * Supports redis:// and rediss:// URLs, AUTH, SELECT, and pipelined commands.
 */
export class RedisClient {
  constructor(redisUrl) {
    const parsed = new URL(redisUrl);
    this.host = parsed.hostname || '127.0.0.1';
    this.port = Number(parsed.port) || 6379;
    this.useTls = parsed.protocol === 'rediss:';
    this.username = parsed.username ? decodeURIComponent(parsed.username) : '';
    this.password = parsed.password ? decodeURIComponent(parsed.password) : '';
    this.db = parsed.pathname && parsed.pathname.length > 1 ? Number(parsed.pathname.slice(1)) : 0;

    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.queue = [];
    this.connectPromise = null;
  }

  async connect() {
    if (this.socket && !this.socket.destroyed) return;
    if (this.connectPromise) return this.connectPromise;

    this.connectPromise = new Promise((resolve, reject) => {
      const sock = this.useTls
        ? tls.connect({ host: this.host, port: this.port, servername: this.host })
        : net.createConnection({ host: this.host, port: this.port });

      const onError = (err) => {
        this.connectPromise = null;
        reject(err);
      };

      sock.once('error', onError);
      sock.once(this.useTls ? 'secureConnect' : 'connect', async () => {
        sock.off('error', onError);
        this.socket = sock;
        sock.on('data', (chunk) => this._onData(chunk));
        sock.on('close', () => this._onClose(new Error('Redis connection closed')));
        sock.on('error', (err) => this._onClose(err));

        try {
          if (this.password) {
            if (this.username) {
              await this._rawCommand(['AUTH', this.username, this.password]);
            } else {
              await this._rawCommand(['AUTH', this.password]);
            }
          }
          if (this.db > 0) {
            await this._rawCommand(['SELECT', String(this.db)]);
          }
          this.connectPromise = null;
          resolve();
        } catch (authErr) {
          this.connectPromise = null;
          sock.destroy();
          reject(authErr);
        }
      });
    });

    return this.connectPromise;
  }

  async command(...args) {
    await this.connect();
    return this._rawCommand(args.map((a) => String(a)));
  }

  _rawCommand(args) {
    return new Promise((resolve, reject) => {
      if (!this.socket || this.socket.destroyed) {
        return reject(new Error('Redis socket not connected'));
      }
      this.queue.push({ resolve, reject });
      const parts = [`*${args.length}\r\n`];
      for (const arg of args) {
        const buf = Buffer.from(arg, 'utf8');
        parts.push(`$${buf.length}\r\n`, buf, '\r\n');
      }
      this.socket.write(Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p)))));
    });
  }

  _onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (this.queue.length > 0) {
      const parsed = parseResp(this.buffer, 0);
      if (!parsed) break;
      this.buffer = this.buffer.subarray(parsed.nextOffset);
      const pending = this.queue.shift();
      if (parsed.error) pending.reject(parsed.error);
      else pending.resolve(parsed.value);
    }
  }

  _onClose(err) {
    this.socket = null;
    this.connectPromise = null;
    while (this.queue.length > 0) {
      this.queue.shift().reject(err);
    }
  }

  close() {
    if (this.socket) {
      this.socket.destroy();
      this.socket = null;
    }
  }
}

function parseResp(buf, offset) {
  if (offset >= buf.length) return null;
  const prefix = buf[offset];
  const lineEnd = buf.indexOf('\r\n', offset);
  if (lineEnd === -1) return null;
  const line = buf.toString('utf8', offset + 1, lineEnd);

  if (prefix === 0x2b) {
    // +Simple String
    return { value: line, nextOffset: lineEnd + 2 };
  }
  if (prefix === 0x2d) {
    // -Error
    return { error: new Error(line), nextOffset: lineEnd + 2 };
  }
  if (prefix === 0x3a) {
    // :Integer
    return { value: Number.parseInt(line, 10), nextOffset: lineEnd + 2 };
  }
  if (prefix === 0x24) {
    // $Bulk String
    const len = Number.parseInt(line, 10);
    if (len === -1) return { value: null, nextOffset: lineEnd + 2 };
    const start = lineEnd + 2;
    const end = start + len;
    if (buf.length < end + 2) return null;
    return { value: buf.toString('utf8', start, end), nextOffset: end + 2 };
  }
  if (prefix === 0x2a) {
    // *Array
    const count = Number.parseInt(line, 10);
    if (count === -1) return { value: null, nextOffset: lineEnd + 2 };
    const items = [];
    let cur = lineEnd + 2;
    for (let i = 0; i < count; i++) {
      const item = parseResp(buf, cur);
      if (!item) return null;
      if (item.error) return item;
      items.push(item.value);
      cur = item.nextOffset;
    }
    return { value: items, nextOffset: cur };
  }
  return { error: new Error(`Unexpected RESP prefix: ${prefix}`), nextOffset: lineEnd + 2 };
}
