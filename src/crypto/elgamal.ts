import { ElGamalPrivateKey, ElGamalPublicKey, ElGamalSignature } from '../types';
import {
  bigIntToHex,
  bytesToBigInt,
  hexToBigInt,
  modInverse,
  modPow,
  randomBigIntBits,
  randomBigIntRange,
} from './bigIntMath';
import { generatePrimeMillerRabin, isProbablePrimeMillerRabin } from './millerRabin';

export interface ElGamalKeyPairWithMeta {
  publicKey: ElGamalPublicKey;
  privateKey: ElGamalPrivateKey;
  generationMs: number;
}

/**
 * Generates an ElGamal signing keypair using our Miller-Rabin prime generator:
 * - q: 264-bit prime (> 256-bit SHA-256 hash)
 * - p = k * q + 1: 512-bit prime
 * - g: generator of the order-q subgroup in Z_p*
 */
export async function generateElGamalKeyPair(): Promise<ElGamalKeyPairWithMeta> {
  const start = performance.now();
  const qRes = await generatePrimeMillerRabin(264, 20);
  const q = qRes.prime;

  let p = 0n;
  let k = 0n;
  while (true) {
    // Pick random even 248-bit k so p = k*q + 1 is ~512 bits and odd
    k = randomBigIntBits(248, false);
    if ((k & 1n) === 1n) k += 1n;
    const candidate = k * q + 1n;
    if (isProbablePrimeMillerRabin(candidate, 20)) {
      p = candidate;
      break;
    }
    await new Promise((r) => setTimeout(r, 0));
  }

  let g = 1n;
  while (g <= 1n) {
    const h = randomBigIntRange(2n, p - 2n);
    g = modPow(h, k, p);
  }

  const x = randomBigIntRange(2n, q - 2n);
  const y = modPow(g, x, p);

  return {
    publicKey: {
      p: bigIntToHex(p),
      q: bigIntToHex(q),
      g: bigIntToHex(g),
      y: bigIntToHex(y),
      bits: p.toString(2).length,
    },
    privateKey: {
      x: bigIntToHex(x),
    },
    generationMs: Math.round(performance.now() - start),
  };
}

/**
 * Signs a SHA-256 hash with ElGamal private key x -> (r, s).
 */
export function signElGamal(
  sha256Bytes: Uint8Array,
  pub: ElGamalPublicKey,
  priv: ElGamalPrivateKey
): ElGamalSignature {
  const p = hexToBigInt(pub.p);
  const q = hexToBigInt(pub.q);
  const g = hexToBigInt(pub.g);
  const x = hexToBigInt(priv.x);
  const h = bytesToBigInt(sha256Bytes) % q;

  while (true) {
    const k = randomBigIntRange(2n, q - 2n);
    const r = modPow(g, k, p);
    const kInv = modInverse(k, q);
    const xr = (x * (r % q)) % q;
    const diff = ((h - xr) % q + q) % q;
    const s = (diff * kInv) % q;
    if (s !== 0n && r !== 0n) {
      return {
        r: bigIntToHex(r),
        s: bigIntToHex(s),
      };
    }
  }
}

/**
 * Verifies an ElGamal signature (r, s) against SHA-256(paper):
 * Checks y^r * r^s ≡ g^H (mod p).
 */
export function verifyElGamal(
  sha256Bytes: Uint8Array,
  signature: ElGamalSignature,
  pub: ElGamalPublicKey
): boolean {
  try {
    const p = hexToBigInt(pub.p);
    const q = hexToBigInt(pub.q);
    const g = hexToBigInt(pub.g);
    const y = hexToBigInt(pub.y);
    const r = hexToBigInt(signature.r);
    const s = hexToBigInt(signature.s);

    if (r <= 0n || r >= p || s <= 0n || s >= q) {
      return false;
    }

    const h = bytesToBigInt(sha256Bytes) % q;
    const lhs = (modPow(y, r, p) * modPow(r, s, p)) % p;
    const rhs = modPow(g, h, p);

    return lhs === rhs;
  } catch {
    return false;
  }
}
