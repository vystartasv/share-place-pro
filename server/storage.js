import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';

/**
 * Local chunked encrypted blob store.
 * Each drop lives in <storageDir>/<dropId>/<chunkIndex>.bin
 * Easily swappable for Cloudflare R2 / AWS S3 presigned URLs using the same interface.
 */
export class LocalChunkStorage {
  constructor(baseDir) {
    this.baseDir = baseDir;
    fs.mkdirSync(baseDir, { recursive: true });
  }

  _dropDir(dropId) {
    // Strictly sanitize dropId to prevent path traversal
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(dropId)) {
      throw new Error('Invalid dropId');
    }
    return path.join(this.baseDir, dropId);
  }

  _chunkPath(dropId, chunkIndex) {
    if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 100_000) {
      throw new Error('Invalid chunkIndex');
    }
    return path.join(this._dropDir(dropId), `${chunkIndex}.bin`);
  }

  async writeChunk(dropId, chunkIndex, readableStream, maxBytes) {
    const dir = this._dropDir(dropId);
    await fsp.mkdir(dir, { recursive: true });
    const filePath = this._chunkPath(dropId, chunkIndex);
    const tmpPath = `${filePath}.tmp`;

    let bytesWritten = 0;
    const out = fs.createWriteStream(tmpPath);

    try {
      for await (const buf of readableStream) {
        bytesWritten += buf.length;
        if (bytesWritten > maxBytes) {
          out.destroy();
          await fsp.rm(tmpPath, { force: true });
          const err = new Error('Chunk exceeds maximum allowed size');
          err.statusCode = 413;
          throw err;
        }
        if (!out.write(buf)) {
          await new Promise((resolve) => out.once('drain', resolve));
        }
      }
      await new Promise((resolve, reject) => {
        out.end((err) => (err ? reject(err) : resolve()));
      });
      await fsp.rename(tmpPath, filePath);
      return bytesWritten;
    } catch (err) {
      out.destroy();
      await fsp.rm(tmpPath, { force: true }).catch(() => {});
      throw err;
    }
  }

  async hasChunk(dropId, chunkIndex) {
    try {
      await fsp.access(this._chunkPath(dropId, chunkIndex));
      return true;
    } catch {
      return false;
    }
  }

  createChunkReadStream(dropId, chunkIndex) {
    return fs.createReadStream(this._chunkPath(dropId, chunkIndex));
  }

  async getChunkSize(dropId, chunkIndex) {
    const stat = await fsp.stat(this._chunkPath(dropId, chunkIndex));
    return stat.size;
  }

  async deleteDrop(dropId) {
    try {
      const dir = this._dropDir(dropId);
      await fsp.rm(dir, { recursive: true, force: true });
    } catch {
      // Ignore already-deleted paths
    }
  }
}
