import math
import secrets
import time
from typing import Dict, List, Tuple

from miller_rabin import generate_prime_miller_rabin


def int_to_hex(n: int) -> str:
    h = format(n, "x")
    return ("0" + h) if len(h) % 2 == 1 else h


def generate_rsa_keypair(bits: int = 2048) -> Dict:
    """Generates an RSA keypair with CRT parameters using Miller-Rabin primes."""
    start = time.perf_counter()
    half_bits = bits // 2
    e = 65537
    rounds = 20 if bits >= 1024 else 16

    total_candidates = 0
    while True:
        p, c_p, _ = generate_prime_miller_rabin(half_bits, rounds)
        total_candidates += c_p
        if (p - 1) % e == 0:
            continue

        q, c_q, _ = generate_prime_miller_rabin(bits - half_bits, rounds)
        total_candidates += c_q
        if q == p or (q - 1) % e == 0:
            continue

        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            break

    if p < q:
        p, q = q, p

    n = p * q
    d = pow(e, -1, phi)
    dp = d % (p - 1)
    dq = d % (q - 1)
    qinv = pow(q, -1, p)

    return {
        "publicKey": {
            "n": int_to_hex(n),
            "e": int_to_hex(e),
            "bits": n.bit_length(),
        },
        "privateKey": {
            "p": int_to_hex(p),
            "q": int_to_hex(q),
            "d": int_to_hex(d),
            "dp": int_to_hex(dp),
            "dq": int_to_hex(dq),
            "qinv": int_to_hex(qinv),
        },
        "generationMs": round((time.perf_counter() - start) * 1000),
        "candidatesTested": total_candidates,
    }


def rsa_encrypt_aes_key(aes_key_bytes: bytes, public_key: Dict) -> str:
    """Encrypts a 32-byte AES key with PKCS#1 v1.5 random padding under RSA."""
    n = int(public_key["n"], 16)
    e = int(public_key["e"], 16)
    modulus_bytes = (n.bit_length() + 7) // 8

    ps_len = modulus_bytes - 3 - len(aes_key_bytes)
    if ps_len < 8:
        raise ValueError("RSA modulus too small for padded AES key")

    ps = bytearray()
    while len(ps) < ps_len:
        b = secrets.randbits(8)
        if b != 0:
            ps.append(b)

    padded = b"\x00\x02" + bytes(ps) + b"\x00" + aes_key_bytes
    m = int.from_bytes(padded, "big")
    c = pow(m, e, n)
    return int_to_hex(c)


def rsa_decrypt_crt(cipher_int: int, private_key: Dict) -> Tuple[int, float]:
    """Decrypts RSA ciphertext using the Chinese Remainder Theorem (CRT)."""
    start = time.perf_counter()
    p = int(private_key["p"], 16)
    q = int(private_key["q"], 16)
    dp = int(private_key["dp"], 16)
    dq = int(private_key["dq"], 16)
    qinv = int(private_key["qinv"], 16)

    m1 = pow(cipher_int, dp, p)
    m2 = pow(cipher_int, dq, q)
    h = (qinv * ((m1 - m2) % p)) % p
    m = m2 + h * q

    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    return m, duration_ms


def rsa_decrypt_aes_key_with_crt(
    encrypted_aes_key_hex: str, private_key: Dict, modulus_bits: int
) -> Tuple[bytes, float]:
    """Decrypts wrapped AES key using RSA-CRT and strips PKCS#1 v1.5 padding."""
    c = int(encrypted_aes_key_hex, 16)
    m, duration_ms = rsa_decrypt_crt(c, private_key)

    modulus_bytes = (modulus_bits + 7) // 8
    padded = m.to_bytes(modulus_bytes, "big")

    if padded[0] != 0x00 or padded[1] != 0x02:
        raise ValueError("RSA padding check failed (key mismatch or tampering)")

    sep_index = padded.find(b"\x00", 2)
    if sep_index < 10:
        raise ValueError("RSA padding separator invalid")

    return padded[sep_index + 1 :], duration_ms


def rsa_encrypt_aes_key_test_blocks(aes_key_bytes: bytes, test_public_key: Dict) -> List[str]:
    """Encrypts the 32-byte AES key as eight 32-bit blocks under the 48-bit test RSA key."""
    n = int(test_public_key["n"], 16)
    e = int(test_public_key["e"], 16)
    blocks: List[str] = []
    for i in range(0, len(aes_key_bytes), 4):
        chunk = aes_key_bytes[i : i + 4]
        m = int.from_bytes(chunk, "big")
        c = pow(m, e, n)
        blocks.append(int_to_hex(c))
    return blocks


def rsa_decrypt_aes_key_test_blocks(blocks: List[str], d: int, n: int) -> bytes:
    """Decrypts the eight 32-bit RSA test blocks using factored private exponent d."""
    out = bytearray()
    for b_hex in blocks:
        c = int(b_hex, 16)
        m = pow(c, d, n)
        out.extend(m.to_bytes(4, "big"))
    return bytes(out)
