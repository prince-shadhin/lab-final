import { modPow, randomBigIntBits, randomBigIntRange } from './bigIntMath';

const SMALL_PRIMES: bigint[] = [
  2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n, 53n,
  59n, 61n, 67n, 71n, 73n, 79n, 83n, 89n, 97n, 101n, 103n, 107n, 109n, 113n,
  127n, 131n, 137n, 139n, 149n, 151n, 157n, 163n, 167n, 173n, 179n, 181n, 191n,
  193n, 197n, 199n, 211n, 223n, 227n, 229n, 233n, 239n, 241n, 251n, 257n, 263n,
  269n, 271n, 277n, 281n, 283n, 293n, 307n, 311n, 313n, 317n, 331n, 337n, 347n,
  349n, 353n, 359n, 367n, 373n, 379n, 383n, 389n, 397n, 401n, 409n, 419n, 421n,
  431n, 433n, 439n, 443n, 449n, 457n, 461n, 463n, 467n, 479n, 487n, 491n, 499n,
  503n, 509n, 521n, 523n, 541n,
];

/**
 * Custom Miller-Rabin probabilistic primality test.
 * Returns true if n is probably prime after `rounds` random witness checks.
 */
export function isProbablePrimeMillerRabin(n: bigint, rounds = 24): boolean {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }

  // Write n - 1 = d * 2^r with d odd
  let d = n - 1n;
  let r = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    r++;
  }

  for (let i = 0; i < rounds; i++) {
    const a = randomBigIntRange(2n, n - 2n);
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;

    let witnessFoundComposite = true;
    for (let j = 1; j < r; j++) {
      x = (x * x) % n;
      if (x === n - 1n) {
        witnessFoundComposite = false;
        break;
      }
    }
    if (witnessFoundComposite) return false;
  }

  return true;
}

export interface PrimeGenerationResult {
  prime: bigint;
  candidatesTested: number;
  durationMs: number;
}

const yieldFrame = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

/**
 * Generates an exact `bits`-wide probable prime using our Miller-Rabin tester.
 */
export async function generatePrimeMillerRabin(
  bits: number,
  rounds = 24
): Promise<PrimeGenerationResult> {
  const start = performance.now();
  let candidatesTested = 0;

  while (true) {
    let candidate = randomBigIntBits(bits, true);
    // Step through consecutive odd integers from a random starting point for speed
    for (let step = 0; step < 500; step++) {
      candidatesTested++;
      if (isProbablePrimeMillerRabin(candidate, rounds)) {
        return {
          prime: candidate,
          candidatesTested,
          durationMs: Math.round(performance.now() - start),
        };
      }
      candidate += 2n;
    }
    await yieldFrame();
  }
}

export function hasSmallPrimeDivisor(n: bigint): boolean {
  for (const p of SMALL_PRIMES) {
    if (n === p) return false;
    if (n % p === 0n) return true;
  }
  return false;
}
