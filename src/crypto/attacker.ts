import { bigIntToHex, gcd, hexToBigInt, modInverse, randomBigIntRange } from './bigIntMath';
import { rsaDecryptAesKeyTestBlocks } from './rsa';
import { aes256CtrDecrypt } from './aes';

export interface FactorProgress {
  iterations: number;
  elapsedMs: number;
}

export interface FactorResult {
  factored: boolean;
  p?: string;
  q?: string;
  d?: string;
  iterations: number;
  elapsedMs: number;
}

const yieldToUi = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

/**
 * Runs real integer factorization (trial division + Pollard's rho with Brent's cycle detection)
 * up to `maxMs` milliseconds, yielding periodically so the UI timer stays responsive.
 */
export async function factorModulusPollardRho(
  nHex: string,
  eHex: string,
  options: {
    maxMs: number;
    signal?: AbortSignal;
    onProgress?: (progress: FactorProgress) => void;
  }
): Promise<FactorResult> {
  const n = hexToBigInt(nHex);
  const e = hexToBigInt(eHex);
  const start = performance.now();
  let iterations = 0;

  if ((n & 1n) === 0n) {
    const p = 2n;
    const q = n / 2n;
    const d = modInverse(e, (p - 1n) * (q - 1n));
    return {
      factored: true,
      p: bigIntToHex(p),
      q: bigIntToHex(q),
      d: bigIntToHex(d),
      iterations: 1,
      elapsedMs: Math.round(performance.now() - start),
    };
  }

  // Quick small-prime trial division
  for (let trial = 3n; trial < 2000n; trial += 2n) {
    iterations++;
    if (n % trial === 0n) {
      const p = trial;
      const q = n / trial;
      const d = modInverse(e, (p - 1n) * (q - 1n));
      return {
        factored: true,
        p: bigIntToHex(p),
        q: bigIntToHex(q),
        d: bigIntToHex(d),
        iterations,
        elapsedMs: Math.round(performance.now() - start),
      };
    }
  }

  // Pollard's rho (Brent's variant)
  while (true) {
    const c = randomBigIntRange(1n, n - 1n);
    let y = randomBigIntRange(1n, n - 1n);
    const m = 128n;
    let g = 1n;
    let r = 1n;
    let qProd = 1n;
    let x = y;
    let ys = y;

    while (g === 1n) {
      x = y;
      for (let i = 0n; i < r; i++) {
        y = (y * y + c) % n;
      }

      let k = 0n;
      while (k < r && g === 1n) {
        ys = y;
        const limit = m < r - k ? m : r - k;
        for (let i = 0n; i < limit; i++) {
          y = (y * y + c) % n;
          const diff = x > y ? x - y : y - x;
          qProd = (qProd * diff) % n;
          iterations++;

          if (iterations % 400 === 0) {
            const elapsed = performance.now() - start;
            options.onProgress?.({ iterations, elapsedMs: elapsed });
            if (options.signal?.aborted || elapsed >= options.maxMs) {
              return {
                factored: false,
                iterations,
                elapsedMs: Math.round(elapsed),
              };
            }
            await yieldToUi();
          }
        }
        g = gcd(qProd, n);
        k += m;
      }
      r <<= 1n;
    }

    if (g === n) {
      while (true) {
        ys = (ys * ys + c) % n;
        const diff = x > ys ? x - ys : ys - x;
        g = gcd(diff, n);
        iterations++;
        if (g > 1n) break;
      }
    }

    if (g > 1n && g < n) {
      const p = g;
      const q = n / g;
      const phi = (p - 1n) * (q - 1n);
      const d = modInverse(e, phi);
      return {
        factored: true,
        p: bigIntToHex(p),
        q: bigIntToHex(q),
        d: bigIntToHex(d),
        iterations,
        elapsedMs: Math.round(performance.now() - start),
      };
    }

    const elapsed = performance.now() - start;
    if (options.signal?.aborted || elapsed >= options.maxMs) {
      return {
        factored: false,
        iterations,
        elapsedMs: Math.round(elapsed),
      };
    }
  }
}

export async function recoverPaperFromBrokenTestKey(
  dHex: string,
  nHex: string,
  encryptedAesKeyTestBlocks: string[],
  encryptedPaperHex: string,
  ivHex: string
): Promise<{ aesKeyBytes: Uint8Array; plaintextBytes: Uint8Array }> {
  const d = hexToBigInt(dHex);
  const n = hexToBigInt(nHex);
  const aesKeyBytes = rsaDecryptAesKeyTestBlocks(encryptedAesKeyTestBlocks, d, n);
  const plaintextBytes = await aes256CtrDecrypt(encryptedPaperHex, aesKeyBytes, ivHex);
  return { aesKeyBytes, plaintextBytes };
}
