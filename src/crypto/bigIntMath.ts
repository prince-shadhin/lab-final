export function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  if (mod === 1n) return 0n;
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

export function modInverse(a: bigint, m: bigint): bigint {
  let m0 = m;
  let x0 = 0n;
  let x1 = 1n;
  let aa = ((a % m) + m) % m;

  if (m === 1n) return 0n;

  while (aa > 1n) {
    if (m0 === 0n) {
      throw new Error('Modular inverse does not exist');
    }
    const q = aa / m0;
    let t = m0;
    m0 = aa % m0;
    aa = t;

    t = x0;
    x0 = x1 - q * x0;
    x1 = t;
  }

  if (aa !== 1n) {
    throw new Error('Modular inverse does not exist');
  }

  return x1 < 0n ? x1 + m : x1;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  const padded = clean.length % 2 === 1 ? '0' + clean : clean;
  const out = new Uint8Array(padded.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(padded.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bigIntToHex(n: bigint): string {
  if (n < 0n) throw new Error('Negative BigInt not supported for hex');
  const hex = n.toString(16);
  return hex.length % 2 === 1 ? '0' + hex : hex;
}

export function hexToBigInt(hex: string): bigint {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (!clean) return 0n;
  return BigInt('0x' + clean);
}

export function bytesToBigInt(bytes: Uint8Array): bigint {
  if (bytes.length === 0) return 0n;
  return BigInt('0x' + bytesToHex(bytes));
}

export function bigIntToBytes(n: bigint, fixedLength?: number): Uint8Array {
  let hex = n.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  const raw = hexToBytes(hex);
  if (fixedLength === undefined) return raw;
  if (raw.length === fixedLength) return raw;
  if (raw.length > fixedLength) {
    return raw.slice(raw.length - fixedLength);
  }
  const padded = new Uint8Array(fixedLength);
  padded.set(raw, fixedLength - raw.length);
  return padded;
}

export function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

export function randomBigIntBits(bits: number, forceOdd = false): bigint {
  const byteLen = Math.ceil(bits / 8);
  const bytes = randomBytes(byteLen);
  const excessBits = byteLen * 8 - bits;
  if (excessBits > 0) {
    bytes[0] &= (1 << (8 - excessBits)) - 1;
  }
  // Set top bit so the integer has exact bit-length
  const topBitMask = 1 << ((bits - 1) % 8);
  bytes[0] |= topBitMask;
  if (forceOdd) {
    bytes[byteLen - 1] |= 1;
  }
  return bytesToBigInt(bytes);
}

export function randomBigIntRange(min: bigint, max: bigint): bigint {
  if (max <= min) return min;
  const range = max - min + 1n;
  const bitLen = range.toString(2).length;
  const byteLen = Math.ceil(bitLen / 8);
  const excessBits = byteLen * 8 - bitLen;
  const topMask = excessBits > 0 ? (1 << (8 - excessBits)) - 1 : 0xff;

  while (true) {
    const bytes = randomBytes(byteLen);
    bytes[0] &= topMask;
    const candidate = bytesToBigInt(bytes);
    if (candidate < range) {
      return min + candidate;
    }
  }
}

export function formatHexPreview(hex: string, head = 6, tail = 4): string {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length <= head + tail + 3) return clean;
  return `${clean.slice(0, head)}...${clean.slice(-tail)}`;
}
