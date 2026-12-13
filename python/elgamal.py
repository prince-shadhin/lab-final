import secrets
import time
from typing import Dict

from miller_rabin import generate_prime_miller_rabin, is_probable_prime_miller_rabin
from rsa_crt import int_to_hex


def generate_elgamal_keypair() -> Dict:
    """Generates a 512-bit ElGamal signing keypair over a 264-bit prime-order subgroup."""
    start = time.perf_counter()
    q, _, _ = generate_prime_miller_rabin(264, rounds=20)

    while True:
        # Pick random even 248-bit k so p = k*q + 1 is ~512 bits
        k = secrets.randbits(248) | (1 << 247)
        if k & 1:
            k += 1
        candidate = k * q + 1
        if is_probable_prime_miller_rabin(candidate, rounds=20):
            p = candidate
            break

    g = 1
    while g <= 1:
        h = secrets.randbelow(p - 3) + 2
        g = pow(h, k, p)

    x = secrets.randbelow(q - 3) + 2
    y = pow(g, x, p)

    return {
        "publicKey": {
            "p": int_to_hex(p),
            "q": int_to_hex(q),
            "g": int_to_hex(g),
            "y": int_to_hex(y),
            "bits": p.bit_length(),
        },
        "privateKey": {
            "x": int_to_hex(x),
        },
        "generationMs": round((time.perf_counter() - start) * 1000),
    }


def sign_elgamal(sha256_bytes: bytes, public_key: Dict, private_key: Dict) -> Dict[str, str]:
    """Signs a SHA-256 digest with ElGamal private key x -> (r, s)."""
    p = int(public_key["p"], 16)
    q = int(public_key["q"], 16)
    g = int(public_key["g"], 16)
    x = int(private_key["x"], 16)
    h = int.from_bytes(sha256_bytes, "big") % q

    while True:
        k = secrets.randbelow(q - 3) + 2
        r = pow(g, k, p)
        k_inv = pow(k, -1, q)
        xr = (x * (r % q)) % q
        s = ((h - xr) * k_inv) % q
        if s != 0 and r != 0:
            return {"r": int_to_hex(r), "s": int_to_hex(s)}


def verify_elgamal(sha256_bytes: bytes, signature: Dict[str, str], public_key: Dict) -> bool:
    """Verifies ElGamal signature (r, s): checks y^r * r^s == g^H (mod p)."""
    try:
        p = int(public_key["p"], 16)
        q = int(public_key["q"], 16)
        g = int(public_key["g"], 16)
        y = int(public_key["y"], 16)
        r = int(signature["r"], 16)
        s = int(signature["s"], 16)

        if r <= 0 or r >= p or s <= 0 or s >= q:
            return False

        h = int.from_bytes(sha256_bytes, "big") % q
        lhs = (pow(y, r, p) * pow(r, s, p)) % p
        rhs = pow(g, h, p)
        return lhs == rhs
    except Exception:
        return False
