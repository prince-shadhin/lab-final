import math
import secrets
import threading
import time
from typing import Callable, Dict, List, Optional

from aes_ctr import aes256_ctr_decrypt
from rsa_crt import int_to_hex, rsa_decrypt_aes_key_test_blocks


def factor_modulus_pollard_rho(
    n_hex: str,
    e_hex: str,
    max_seconds: float = 60.0,
    stop_event: Optional[threading.Event] = None,
    on_progress: Optional[Callable[[int, float], None]] = None,
) -> Dict:
    """Factors n = p * q using trial division + Brent's Pollard rho in Python."""
    n = int(n_hex, 16)
    e = int(e_hex, 16)
    start = time.perf_counter()
    iterations = 0

    if n % 2 == 0:
        p, q = 2, n // 2
        d = pow(e, -1, (p - 1) * (q - 1))
        return {
            "factored": True,
            "p": int_to_hex(p),
            "q": int_to_hex(q),
            "d": int_to_hex(d),
            "iterations": 1,
            "elapsedMs": round((time.perf_counter() - start) * 1000),
        }

    for trial in range(3, 2000, 2):
        iterations += 1
        if n % trial == 0:
            p, q = trial, n // trial
            d = pow(e, -1, (p - 1) * (q - 1))
            return {
                "factored": True,
                "p": int_to_hex(p),
                "q": int_to_hex(q),
                "d": int_to_hex(d),
                "iterations": iterations,
                "elapsedMs": round((time.perf_counter() - start) * 1000),
            }

    while True:
        c = secrets.randbelow(n - 2) + 1
        y = secrets.randbelow(n - 2) + 1
        m = 128
        g = 1
        r = 1
        q_prod = 1
        x = y
        ys = y

        while g == 1:
            x = y
            for _ in range(r):
                y = (y * y + c) % n

            k = 0
            while k < r and g == 1:
                ys = y
                limit = min(m, r - k)
                for _ in range(limit):
                    y = (y * y + c) % n
                    q_prod = (q_prod * abs(x - y)) % n
                    iterations += 1

                    if iterations % 500 == 0:
                        elapsed = time.perf_counter() - start
                        if on_progress:
                            on_progress(iterations, elapsed)
                        if (stop_event and stop_event.is_set()) or elapsed >= max_seconds:
                            return {
                                "factored": False,
                                "iterations": iterations,
                                "elapsedMs": round(elapsed * 1000),
                            }
                g = math.gcd(q_prod, n)
                k += m
            r <<= 1

        if g == n:
            while True:
                ys = (ys * ys + c) % n
                g = math.gcd(abs(x - ys), n)
                iterations += 1
                if g > 1:
                    break

        if 1 < g < n:
            p = g
            q = n // g
            phi = (p - 1) * (q - 1)
            d = pow(e, -1, phi)
            return {
                "factored": True,
                "p": int_to_hex(p),
                "q": int_to_hex(q),
                "d": int_to_hex(d),
                "iterations": iterations,
                "elapsedMs": round((time.perf_counter() - start) * 1000),
            }

        elapsed = time.perf_counter() - start
        if (stop_event and stop_event.is_set()) or elapsed >= max_seconds:
            return {
                "factored": False,
                "iterations": iterations,
                "elapsedMs": round(elapsed * 1000),
            }


def recover_paper_from_broken_test_key(
    d_hex: str,
    n_hex: str,
    encrypted_aes_key_test_blocks: List[str],
    encrypted_paper_hex: str,
    iv_hex: str,
) -> Dict:
    """Recovers the 256-bit AES key and plaintext paper from a factored 48-bit test RSA key."""
    d = int(d_hex, 16)
    n = int(n_hex, 16)
    aes_key_bytes = rsa_decrypt_aes_key_test_blocks(encrypted_aes_key_test_blocks, d, n)
    plaintext_bytes = aes256_ctr_decrypt(encrypted_paper_hex, aes_key_bytes, iv_hex)
    return {
        "aesKeyHex": aes_key_bytes.hex(),
        "plaintextBytes": plaintext_bytes,
    }
