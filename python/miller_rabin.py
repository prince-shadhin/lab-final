import secrets
import time
from typing import Tuple

SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
    59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
    127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191,
    193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263,
    269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347,
    349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499,
    503, 509, 521, 523, 541,
]


def is_probable_prime_miller_rabin(n: int, rounds: int = 24) -> bool:
    """Custom Miller-Rabin probabilistic primality test."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Write n - 1 = d * 2^r with d odd
    d = n - 1
    r = 0
    while (d & 1) == 0:
        d >>= 1
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_prime_miller_rabin(bits: int, rounds: int = 24) -> Tuple[int, int, int]:
    """Generates a `bits`-wide probable prime using Miller-Rabin.

    Returns (prime, candidates_tested, duration_ms).
    """
    start = time.perf_counter()
    candidates = 0

    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        for _ in range(500):
            candidates += 1
            if is_probable_prime_miller_rabin(candidate, rounds):
                elapsed_ms = round((time.perf_counter() - start) * 1000)
                return candidate, candidates, elapsed_ms
            candidate += 2
