"""Standalone CLI demonstration of the SecureExam Python cryptographic pipeline."""

import sys
from pathlib import Path

PYTHON_DIR = Path(__file__).resolve().parent
if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

from aes_ctr import (
    aes256_ctr_decrypt,
    aes256_ctr_encrypt,
    generate_aes256_key,
    sha256_digest,
)
from attacker import factor_modulus_pollard_rho, recover_paper_from_broken_test_key
from elgamal import generate_elgamal_keypair, sign_elgamal, verify_elgamal
from rsa_crt import (
    generate_rsa_keypair,
    rsa_decrypt_aes_key_with_crt,
    rsa_encrypt_aes_key,
    rsa_encrypt_aes_key_test_blocks,
)


def main() -> None:
    print("=== Screen 1: Register and generate keys (Miller-Rabin) ===")
    teacher_elg = generate_elgamal_keypair()
    controller_rsa = generate_rsa_keypair(2048)
    controller_test_rsa = generate_rsa_keypair(48)
    print(f"Teacher ElGamal: {teacher_elg['publicKey']['bits']}-bit ({teacher_elg['generationMs']} ms)")
    print(f"Controller RSA: {controller_rsa['publicKey']['bits']}-bit ({controller_rsa['generationMs']} ms)")
    print(f"Controller Test RSA: {controller_test_rsa['publicKey']['bits']}-bit ({controller_test_rsa['generationMs']} ms)")

    print("\n=== Screen 2: Teacher signs and encrypts question paper ===")
    paper = b"CSE-321 Final Exam: Prove Chinese Remainder Theorem decryption for RSA."
    digest = sha256_digest(paper)
    signature = sign_elgamal(digest, teacher_elg["publicKey"], teacher_elg["privateKey"])
    aes_key = generate_aes256_key()
    cipher_hex, iv_hex = aes256_ctr_encrypt(paper, aes_key)
    enc_aes_hex = rsa_encrypt_aes_key(aes_key, controller_rsa["publicKey"])
    enc_test_blocks = rsa_encrypt_aes_key_test_blocks(aes_key, controller_test_rsa["publicKey"])
    print(f"SHA-256: {digest.hex()[:12]}...")
    print(f"ElGamal (r, s): ({signature['r'][:10]}..., {signature['s'][:10]}...)")
    print(f"AES-256 ciphertext: {cipher_hex[:16]}...")

    print("\n=== Screen 3: Exam Controller verifies with CRT ===")
    dec_aes, crt_ms = rsa_decrypt_aes_key_with_crt(
        enc_aes_hex, controller_rsa["privateKey"], controller_rsa["publicKey"]["bits"]
    )
    dec_paper = aes256_ctr_decrypt(cipher_hex, dec_aes, iv_hex)
    dec_digest = sha256_digest(dec_paper)
    is_valid = verify_elgamal(dec_digest, signature, teacher_elg["publicKey"])
    print(f"CRT decryption time: {crt_ms} ms | Signature valid: {is_valid}")
    print(f"Decrypted paper: {dec_paper.decode('utf-8')}")

    # Simulate tampering
    flipped_byte = f"{(int(cipher_hex[:2], 16) ^ 1):02x}" + cipher_hex[2:]
    tampered_paper = aes256_ctr_decrypt(flipped_byte, dec_aes, iv_hex)
    tampered_valid = verify_elgamal(sha256_digest(tampered_paper), signature, teacher_elg["publicKey"])
    print(f"After 1-bit tamper -> Signature valid: {tampered_valid} (Status: Tampered)")

    print("\n=== Screen 4: Attacker tries to break 48-bit test key vs 2048-bit real key ===")
    test_attack = factor_modulus_pollard_rho(
        controller_test_rsa["publicKey"]["n"], controller_test_rsa["publicKey"]["e"], max_seconds=5.0
    )
    print(f"48-bit test key factored: {test_attack['factored']} in {test_attack['elapsedMs']} ms")
    recovered = recover_paper_from_broken_test_key(
        test_attack["d"], controller_test_rsa["publicKey"]["n"], enc_test_blocks, cipher_hex, iv_hex
    )
    print(f"Recovered via 48-bit break: {recovered['plaintextBytes'].decode('utf-8')}")

    real_attack = factor_modulus_pollard_rho(
        controller_rsa["publicKey"]["n"], controller_rsa["publicKey"]["e"], max_seconds=1.5
    )
    print(f"2048-bit real key factored in 1.5s probe: {real_attack['factored']} ({real_attack['iterations']} iterations)")


if __name__ == "__main__":
    main()
