import { RsaPrivateKey, RsaPublicKey } from '../types';
import {
  bigIntToBytes,
  bigIntToHex,
  bytesToBigInt,
  gcd,
  hexToBigInt,
  modInverse,
  modPow,
  randomBytes,
} from './bigIntMath';
import { generatePrimeMillerRabin } from './millerRabin';

export interface RsaKeyPairWithMeta {
  publicKey: RsaPublicKey;
  privateKey: RsaPrivateKey;
  generationMs: number;
  candidatesTested: number;
}

export async function generateRsaKeyPair(bits: number): Promise<RsaKeyPairWithMeta> {
  const start = performance.now();
  const halfBits = Math.floor(bits / 2);
  const e = 65537n;
  const rounds = bits >= 1024 ? 20 : 16;

  let totalCandidates = 0;
  let p = 0n;
  let q = 0n;
  let phi = 0n;

  while (true) {
    const pRes = await generatePrimeMillerRabin(halfBits, rounds);
    totalCandidates += pRes.candidatesTested;
    if ((pRes.prime - 1n) % e === 0n) continue;

    const qRes = await generatePrimeMillerRabin(bits - halfBits, rounds);
    totalCandidates += qRes.candidatesTested;
    if (qRes.prime === pRes.prime || (qRes.prime - 1n) % e === 0n) continue;

    p = pRes.prime;
    q = qRes.prime;
    phi = (p - 1n) * (q - 1n);
    if (gcd(e, phi) === 1n) break;
  }

  // Ensure p > q for deterministic CRT setup
  if (p < q) {
    const tmp = p;
    p = q;
    q = tmp;
  }

  const n = p * q;
  const d = modInverse(e, phi);
  const dp = d % (p - 1n);
  const dq = d % (q - 1n);
  const qinv = modInverse(q, p);

  return {
    publicKey: {
      n: bigIntToHex(n),
      e: bigIntToHex(e),
      bits: n.toString(2).length,
    },
    privateKey: {
      p: bigIntToHex(p),
      q: bigIntToHex(q),
      d: bigIntToHex(d),
      dp: bigIntToHex(dp),
      dq: bigIntToHex(dq),
      qinv: bigIntToHex(qinv),
    },
    generationMs: Math.round(performance.now() - start),
    candidatesTested: totalCandidates,
  };
}

/**
 * Encrypts a 32-byte AES key using 2048-bit RSA with PKCS#1 v1.5 style random non-zero padding.
 */
export function rsaEncryptAesKey(aesKeyBytes: Uint8Array, pub: RsaPublicKey): string {
  const n = hexToBigInt(pub.n);
  const e = hexToBigInt(pub.e);
  const modulusBytes = Math.ceil(n.toString(2).length / 8);

  // Format: 0x00 || 0x02 || PS (non-zero random bytes) || 0x00 || aesKeyBytes
  const psLen = modulusBytes - 3 - aesKeyBytes.length;
  if (psLen < 8) {
    throw new Error('RSA modulus too small for padded AES key');
  }

  const padded = new Uint8Array(modulusBytes);
  padded[0] = 0x00;
  padded[1] = 0x02;

  const ps = randomBytes(psLen);
  for (let i = 0; i < psLen; i++) {
    while (ps[i] === 0) {
      ps[i] = randomBytes(1)[0];
    }
    padded[2 + i] = ps[i];
  }
  padded[2 + psLen] = 0x00;
  padded.set(aesKeyBytes, 3 + psLen);

  const m = bytesToBigInt(padded);
  const c = modPow(m, e, n);
  return bigIntToHex(c);
}

/**
 * Decrypts an RSA ciphertext using the Chinese Remainder Theorem (CRT).
 */
export function rsaDecryptCrtBigInt(
  c: bigint,
  priv: RsaPrivateKey
): { m: bigint; durationMs: number } {
  const start = performance.now();
  const p = hexToBigInt(priv.p);
  const q = hexToBigInt(priv.q);
  const dp = hexToBigInt(priv.dp);
  const dq = hexToBigInt(priv.dq);
  const qinv = hexToBigInt(priv.qinv);

  const m1 = modPow(c, dp, p);
  const m2 = modPow(c, dq, q);
  const diff = ((m1 - m2) % p + p) % p;
  const h = (qinv * diff) % p;
  const m = m2 + h * q;

  return {
    m,
    durationMs: Number((performance.now() - start).toFixed(2)),
  };
}

/**
 * Decrypts the RSA-encrypted AES key using CRT and removes PKCS#1 v1.5 padding.
 */
export function rsaDecryptAesKeyWithCrt(
  encryptedAesKeyHex: string,
  priv: RsaPrivateKey,
  modulusBits: number
): { aesKeyBytes: Uint8Array; durationMs: number } {
  const c = hexToBigInt(encryptedAesKeyHex);
  const { m, durationMs } = rsaDecryptCrtBigInt(c, priv);

  const modulusBytes = Math.ceil(modulusBits / 8);
  const padded = bigIntToBytes(m, modulusBytes);

  if (padded[0] !== 0x00 || padded[1] !== 0x02) {
    throw new Error('RSA padding check failed (possible key mismatch or tampering)');
  }

  let sepIndex = -1;
  for (let i = 2; i < padded.length; i++) {
    if (padded[i] === 0x00) {
      sepIndex = i;
      break;
    }
  }

  if (sepIndex < 10) {
    throw new Error('RSA padding separator invalid');
  }

  return {
    aesKeyBytes: padded.slice(sepIndex + 1),
    durationMs,
  };
}

/**
 * Encrypts the 32-byte AES key as eight 32-bit chunks under the 48-bit test RSA key
 * so the Attacker Lab can genuinely factor the 48-bit n and recover the exact AES key.
 */
export function rsaEncryptAesKeyTestBlocks(
  aesKeyBytes: Uint8Array,
  testPub: RsaPublicKey
): string[] {
  const n = hexToBigInt(testPub.n);
  const e = hexToBigInt(testPub.e);
  const blocks: string[] = [];

  for (let i = 0; i < aesKeyBytes.length; i += 4) {
    const chunk = aesKeyBytes.slice(i, i + 4);
    const m = bytesToBigInt(chunk);
    const c = modPow(m, e, n);
    blocks.push(bigIntToHex(c));
  }

  return blocks;
}

export function rsaDecryptAesKeyTestBlocks(
  blocks: string[],
  d: bigint,
  n: bigint
): Uint8Array {
  const out = new Uint8Array(blocks.length * 4);
  for (let i = 0; i < blocks.length; i++) {
    const c = hexToBigInt(blocks[i]);
    const m = modPow(c, d, n);
    const chunkBytes = bigIntToBytes(m, 4);
    out.set(chunkBytes, i * 4);
  }
  return out;
}
