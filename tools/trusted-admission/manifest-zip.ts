import { crc32, inflateRawSync } from 'node:zlib';

export const manifestLimit = 1024 * 1024;
const filename = Buffer.from('manifest.json');

function requireZip(valid: boolean, message = 'Invalid artifact ZIP'): asserts valid {
  if (!valid) throw new Error(message);
}

// Read the contiguous, single-file ZIP32 layout emitted for an Actions manifest.
export function readManifestZip(zip: Buffer): string {
  const end = zip.length - 22;
  requireZip(end >= 0 && zip.readUInt32LE(end) === 0x06054b50 &&
    zip.readUInt32LE(end + 4) === 0 && zip.readUInt16LE(end + 20) === 0);
  requireZip(zip.readUInt16LE(end + 8) === 1 && zip.readUInt16LE(end + 10) === 1, 'Unexpected artifact entry count');
  const central = zip.readUInt32LE(end + 16);
  requireZip(central >= 30 && central + 46 <= end && central + zip.readUInt32LE(end + 12) === end);
  const directory = zip.subarray(central, end);
  requireZip(directory.readUInt32LE(0) === 0x02014b50 && directory.readUInt32LE(42) === 0 &&
    directory.readUInt16LE(34) === 0 && directory.readUInt16LE(6) <= 20);
  // No extra fields (including ZIP64 or alternate names), comments or additional records.
  requireZip(directory.readUInt16LE(30) === 0 && directory.readUInt16LE(32) === 0 &&
    directory.length === 46 + directory.readUInt16LE(28));
  const fileType = directory.readUInt32LE(38) >>> 28;
  requireZip((directory.readUInt32LE(38) & 0x18) === 0 && (fileType === 0 || fileType === 8));
  requireZip(directory.subarray(46).equals(filename), 'Unexpected artifact entry');

  const flags = directory.readUInt16LE(8);
  const method = directory.readUInt16LE(10);
  requireZip(method === 0 || method === 8, 'Unsupported artifact compression');
  // Allow UTF-8, a streaming descriptor and the two DEFLATE compression-level bits.
  requireZip((flags & ~(method === 0 ? 0x808 : 0x80e)) === 0);
  const checksum = directory.readUInt32LE(16);
  const compressed = directory.readUInt32LE(20);
  const size = directory.readUInt32LE(24);
  requireZip(compressed <= manifestLimit && size <= manifestLimit, 'Artifact manifest is too large');

  const start = 30 + zip.readUInt16LE(26);
  requireZip(zip.readUInt32LE(0) === 0x04034b50 && zip.readUInt16LE(28) === 0 &&
    zip.subarray(4, 14).equals(directory.subarray(6, 16)) && zip.subarray(30, start).equals(directory.subarray(46)));
  const payloadEnd = start + compressed;
  if (flags & 8) {
    // Streaming ZIP32 uses zero placeholders and a 12-byte descriptor, optionally signed.
    requireZip(zip.subarray(14, 26).every(byte => byte === 0));
    const length = central - payloadEnd;
    requireZip(length === 12 || (length === 16 && zip.readUInt32LE(payloadEnd) === 0x08074b50));
    requireZip(zip.subarray(central - 12, central).equals(directory.subarray(16, 28)));
  } else {
    requireZip(payloadEnd === central && zip.subarray(14, 26).equals(directory.subarray(16, 28)));
  }

  const payload = zip.subarray(start, payloadEnd);
  let content: Buffer = payload;
  if (method === 8) {
    try {
      // Node returns the engine with info:true. Its byte count excludes trailing junk.
      const result = inflateRawSync(payload, { info: true, maxOutputLength: Math.max(1, size) }) as unknown as
        { buffer: Buffer; engine: { bytesWritten: number } };
      requireZip(result.engine.bytesWritten === compressed);
      content = result.buffer;
    } catch {
      throw new Error('Invalid artifact deflate stream');
    }
  }
  requireZip(content.length === size);
  requireZip(crc32(content) === checksum, 'Artifact manifest CRC mismatch');
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(content);
  } catch {
    throw new Error('Invalid artifact manifest encoding');
  }
}
