import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

# Ensure local python/ imports resolve regardless of working directory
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

ROOT_DIR = PYTHON_DIR.parent
IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))
if IS_VERCEL or not os.access(ROOT_DIR, os.W_OK):
    DATA_DIR = Path("/tmp/secureexam_data")
else:
    DATA_DIR = ROOT_DIR / "data"

STORE_PATH = DATA_DIR / "store.json"
STORE_LOCK = threading.Lock()
JOBS_LOCK = threading.Lock()
ATTACK_JOBS: Dict[str, Dict[str, Any]] = {}

KV_URL = os.environ.get("KV_REST_API_URL") or os.environ.get("UPSTASH_REDIS_REST_URL")
KV_TOKEN = os.environ.get("KV_REST_API_TOKEN") or os.environ.get("UPSTASH_REDIS_REST_TOKEN")
KV_STORE_KEY = "secureexam:store:v1"


def _kv_request(command_parts: list[str]) -> Optional[Any]:
    if not KV_URL or not KV_TOKEN:
        return None
    req = urllib.request.Request(
        KV_URL.rstrip("/"),
        data=json.dumps(command_parts).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {KV_TOKEN}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
        return payload.get("result")


def load_store() -> Dict[str, Any]:
    with STORE_LOCK:
        if KV_URL and KV_TOKEN:
            try:
                raw = _kv_request(["GET", KV_STORE_KEY])
                if raw:
                    data = json.loads(raw)
                    return {
                        "users": data.get("users", []) if isinstance(data.get("users"), list) else [],
                        "papers": data.get("papers", []) if isinstance(data.get("papers"), list) else [],
                    }
                return {"users": [], "papers": []}
            except Exception:
                pass

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if not STORE_PATH.exists():
            initial = {"users": [], "papers": []}
            STORE_PATH.write_text(json.dumps(initial, indent=2), encoding="utf-8")
            return initial
        try:
            data = json.loads(STORE_PATH.read_text(encoding="utf-8"))
            return {
                "users": data.get("users", []) if isinstance(data.get("users"), list) else [],
                "papers": data.get("papers", []) if isinstance(data.get("papers"), list) else [],
            }
        except Exception:
            return {"users": [], "papers": []}


def save_store(store: Dict[str, Any]) -> None:
    with STORE_LOCK:
        if KV_URL and KV_TOKEN:
            try:
                _kv_request(["SET", KV_STORE_KEY, json.dumps(store)])
                return
            except Exception:
                pass

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        STORE_PATH.write_text(json.dumps(store, indent=2), encoding="utf-8")


def hash_password(password: str, salt: Optional[str] = None) -> Dict[str, str]:
    actual_salt = salt or secrets.token_hex(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=actual_salt.encode("utf-8"),
        n=16384,
        r=8,
        p=1,
        dklen=64,
    ).hex()
    return {"salt": actual_salt, "hash": derived}


def verify_password(password: str, salt: str, expected_hex: str) -> bool:
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt.encode("utf-8"),
        n=16384,
        r=8,
        p=1,
        dklen=64,
    )
    try:
        expected = bytes.fromhex(expected_hex)
    except ValueError:
        return False
    return len(derived) == len(expected) and hmac.compare_digest(derived, expected)


def sanitize_user(user: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": user["id"],
        "fullName": user["fullName"],
        "role": user["role"],
        "rsaPublicKey": user["rsaPublicKey"],
        "rsaTestPublicKey": user["rsaTestPublicKey"],
        "elgamalPublicKey": user["elgamalPublicKey"],
        "createdAt": user["createdAt"],
    }


def iso_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def break_test_key_for_paper(paper: Dict[str, Any]) -> Dict[str, Any]:
    test_pub = paper["receiverTestPublicKeySnapshot"]
    test_res = factor_modulus_pollard_rho(
        test_pub["n"],
        test_pub["e"],
        max_seconds=8.0,
    )
    if not test_res.get("factored"):
        return {"status": "running", "elapsedSec": round(test_res["elapsedMs"] / 1000.0, 2)}

    recovered = recover_paper_from_broken_test_key(
        test_res["d"],
        test_pub["n"],
        paper["encryptedAesKeyTestBlocks"],
        paper["encryptedPaperHex"],
        paper["ivHex"],
    )
    raw_bytes: bytes = recovered["plaintextBytes"]
    file_name = paper.get("fileName", "")
    mime_type = paper.get("mimeType", "")
    is_text = mime_type.startswith("text/") or any(
        file_name.lower().endswith(ext) for ext in (".txt", ".md", ".csv", ".json")
    )
    if is_text:
        preview_text = raw_bytes.decode("utf-8", errors="replace")
    else:
        preview_text = f"[Recovered {len(raw_bytes)} binary bytes of {file_name}]"

    return {
        "status": "broken",
        "elapsedSec": round(max(10, test_res["elapsedMs"]) / 1000.0, 2),
        "p": test_res["p"],
        "q": test_res["q"],
        "d": test_res["d"],
        "aesKeyHex": recovered["aesKeyHex"],
        "recoveredText": preview_text,
        "recoveredBytes": len(raw_bytes),
    }


def run_attack_job(job_id: str, paper: Dict[str, Any]) -> None:
    with JOBS_LOCK:
        job = ATTACK_JOBS[job_id]
        stop_event: threading.Event = job["stopEvent"]

    test_outcome = break_test_key_for_paper(paper)
    if stop_event.is_set():
        return

    with JOBS_LOCK:
        job["testKey"] = test_outcome

    real_pub = paper["receiverPublicKeySnapshot"]

    def on_progress(iterations: int, elapsed: float) -> None:
        with JOBS_LOCK:
            job["realKey"] = {
                "status": "running",
                "elapsedSec": round(elapsed, 1),
                "iterations": iterations,
            }

    real_res = factor_modulus_pollard_rho(
        real_pub["n"],
        real_pub["e"],
        max_seconds=60.0,
        stop_event=stop_event,
        on_progress=on_progress,
    )

    with JOBS_LOCK:
        job["running"] = False
        job["realKey"] = {
            "status": "secure",
            "elapsedSec": min(60, round(real_res["elapsedMs"] / 1000.0)),
            "iterations": real_res["iterations"],
        }


class SecureExamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "engine": "python-3.11",
                    "runtime": "vercel" if IS_VERCEL else "local",
                    "storage": "kv" if (KV_URL and KV_TOKEN) else str(STORE_PATH),
                },
            )
            return

        if path == "/api/users":
            store = load_store()
            self._send_json(200, {"users": [sanitize_user(u) for u in store["users"]]})
            return

        if path == "/api/papers":
            store = load_store()
            papers = store["papers"]
            receiver_id = query.get("receiverId", [None])[0]
            sender_id = query.get("senderId", [None])[0]
            if receiver_id:
                papers = [p for p in papers if p.get("receiverId") == receiver_id]
            if sender_id:
                papers = [p for p in papers if p.get("senderId") == sender_id]
            self._send_json(200, {"papers": list(reversed(papers))})
            return

        if path.startswith("/api/python/attack/"):
            job_id = path.split("/")[-1]
            with JOBS_LOCK:
                job = ATTACK_JOBS.get(job_id)
                if not job:
                    self._send_json(404, {"error": "Attack job not found."})
                    return
                snapshot = {
                    "jobId": job_id,
                    "running": job["running"],
                    "testKey": job["testKey"],
                    "realKey": job["realKey"],
                }
            self._send_json(200, snapshot)
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json()
        except Exception:
            self._send_json(400, {"error": "Invalid JSON body."})
            return

        if path == "/api/auth/register":
            if any(k in body for k in ("rsaPrivateKey", "elgamalPrivateKey", "privateKey")):
                self._send_json(400, {"error": "Private keys must never be transmitted to the server."})
                return

            full_name = str(body.get("fullName", "")).strip()
            role = body.get("role")
            password = body.get("password")
            rsa_pub = body.get("rsaPublicKey")
            rsa_test_pub = body.get("rsaTestPublicKey")
            elg_pub = body.get("elgamalPublicKey")

            if (
                len(full_name) < 2
                or role not in ("teacher", "controller", "attacker")
                or not isinstance(password, str)
                or len(password) < 4
                or not rsa_pub
                or not rsa_test_pub
                or not elg_pub
            ):
                self._send_json(400, {"error": "Invalid registration payload or missing public keys."})
                return

            store = load_store()
            for u in store["users"]:
                if u["fullName"].lower() == full_name.lower() and u["role"] == role:
                    self._send_json(409, {"error": f'A {role} account named "{full_name}" already exists.'})
                    return

            pwd = hash_password(password)
            new_user = {
                "id": str(uuid.uuid4()),
                "fullName": full_name,
                "role": role,
                "passwordSalt": pwd["salt"],
                "passwordHash": pwd["hash"],
                "rsaPublicKey": rsa_pub,
                "rsaTestPublicKey": rsa_test_pub,
                "elgamalPublicKey": elg_pub,
                "createdAt": iso_now(),
            }
            store["users"].append(new_user)
            save_store(store)
            self._send_json(201, {"user": sanitize_user(new_user)})
            return

        if path == "/api/auth/login":
            full_name = str(body.get("fullName", "")).strip()
            role = body.get("role")
            password = body.get("password")
            if not full_name or not isinstance(password, str):
                self._send_json(400, {"error": "Full name and password are required."})
                return

            store = load_store()
            candidate = next(
                (
                    u
                    for u in store["users"]
                    if u["fullName"].lower() == full_name.lower() and (not role or u["role"] == role)
                ),
                None,
            )
            if not candidate or not verify_password(password, candidate["passwordSalt"], candidate["passwordHash"]):
                self._send_json(401, {"error": "Invalid name, role, or password."})
                return

            self._send_json(200, {"user": sanitize_user(candidate)})
            return

        if path == "/api/papers":
            if any(k in body for k in ("plaintext", "plainPaper", "aesKey")):
                self._send_json(400, {"error": "Plaintext papers and raw AES keys are prohibited on the server."})
                return

            required = (
                "fileName",
                "senderId",
                "receiverId",
                "encryptedPaperHex",
                "ivHex",
                "encryptedAesKeyHex",
                "encryptedAesKeyTestBlocks",
                "elgamalSignature",
            )
            if any(not body.get(k) for k in required):
                self._send_json(400, {"error": "Incomplete encrypted paper envelope."})
                return

            store = load_store()
            sender = next((u for u in store["users"] if u["id"] == body["senderId"]), None)
            receiver = next((u for u in store["users"] if u["id"] == body["receiverId"]), None)
            if not sender or not receiver:
                self._send_json(404, {"error": "Sender or receiver account not found."})
                return

            file_name = str(body["fileName"])
            raw_title = str(body.get("title", "")).strip()
            title = raw_title if raw_title else os.path.splitext(file_name)[0]
            record = {
                "id": str(uuid.uuid4()),
                "title": title,
                "fileName": file_name,
                "mimeType": str(body.get("mimeType") or "application/octet-stream"),
                "fileSize": int(body.get("fileSize") or len(body["encryptedPaperHex"]) // 2),
                "senderId": sender["id"],
                "senderName": sender["fullName"],
                "receiverId": receiver["id"],
                "receiverName": receiver["fullName"],
                "encryptedPaperHex": body["encryptedPaperHex"],
                "ivHex": body["ivHex"],
                "encryptedAesKeyHex": body["encryptedAesKeyHex"],
                "encryptedAesKeyTestBlocks": body["encryptedAesKeyTestBlocks"],
                "elgamalSignature": body["elgamalSignature"],
                "receiverPublicKeySnapshot": receiver["rsaPublicKey"],
                "receiverTestPublicKeySnapshot": receiver["rsaTestPublicKey"],
                "createdAt": iso_now(),
                "tamperedCount": 0,
            }
            store["papers"].append(record)
            save_store(store)
            self._send_json(201, {"paper": record})
            return

        if path.startswith("/api/papers/") and path.endswith("/tamper"):
            paper_id = path.split("/")[3]
            store = load_store()
            paper = next((p for p in store["papers"] if p["id"] == paper_id), None)
            if not paper:
                self._send_json(404, {"error": "Paper not found."})
                return

            enc_hex = paper["encryptedPaperHex"]
            if len(enc_hex) >= 2:
                first_byte = int(enc_hex[:2], 16) ^ 0x01
                paper["encryptedPaperHex"] = f"{first_byte:02x}" + enc_hex[2:]
                paper["tamperedCount"] = int(paper.get("tamperedCount", 0)) + 1
                save_store(store)
            self._send_json(200, {"paper": paper})
            return

        if path == "/api/python/keygen":
            rsa_real = generate_rsa_keypair(2048)
            rsa_test = generate_rsa_keypair(48)
            elgamal = generate_elgamal_keypair()
            self._send_json(
                200,
                {
                    "engine": "python-3.11",
                    "rsaReal": rsa_real,
                    "rsaTest": rsa_test,
                    "elgamal": elgamal,
                },
            )
            return

        if path == "/api/python/encrypt-paper":
            try:
                plaintext_bytes = base64.b64decode(body["plaintextBase64"])
                digest = sha256_digest(plaintext_bytes)
                signature = sign_elgamal(
                    digest,
                    body["senderElgamalPublicKey"],
                    body["senderElgamalPrivateKey"],
                )
                aes_key = generate_aes256_key()
                ciphertext_hex, iv_hex = aes256_ctr_encrypt(plaintext_bytes, aes_key)
                enc_aes_hex = rsa_encrypt_aes_key(aes_key, body["receiverRsaPublicKey"])
                enc_aes_test_blocks = rsa_encrypt_aes_key_test_blocks(
                    aes_key, body["receiverRsaTestPublicKey"]
                )
                self._send_json(
                    200,
                    {
                        "engine": "python-3.11",
                        "digestHex": digest.hex(),
                        "elgamalSignature": signature,
                        "encryptedPaperHex": ciphertext_hex,
                        "ivHex": iv_hex,
                        "encryptedAesKeyHex": enc_aes_hex,
                        "encryptedAesKeyTestBlocks": enc_aes_test_blocks,
                    },
                )
            except Exception as exc:
                self._send_json(400, {"error": f"Python encryption error: {exc}"})
            return

        if path == "/api/python/decrypt-verify":
            paper = body.get("paper")
            priv_key = body.get("controllerRsaPrivateKey")
            sender_elg_pub = body.get("senderElgamalPublicKey")
            if not paper or not priv_key or not sender_elg_pub:
                self._send_json(400, {"error": "Missing paper or verification keys."})
                return

            try:
                aes_key, crt_ms = rsa_decrypt_aes_key_with_crt(
                    paper["encryptedAesKeyHex"],
                    priv_key,
                    paper["receiverPublicKeySnapshot"]["bits"],
                )
                plaintext_bytes = aes256_ctr_decrypt(
                    paper["encryptedPaperHex"], aes_key, paper["ivHex"]
                )
                digest = sha256_digest(plaintext_bytes)
                sig_valid = verify_elgamal(
                    digest, paper["elgamalSignature"], sender_elg_pub
                )
                self._send_json(
                    200,
                    {
                        "engine": "python-3.11",
                        "status": "verified" if sig_valid else "tampered",
                        "crtDurationMs": crt_ms,
                        "aesDecrypted": True,
                        "signatureValid": sig_valid,
                        "computedHashHex": digest.hex(),
                        "plaintextBase64": (
                            base64.b64encode(plaintext_bytes).decode("ascii")
                            if sig_valid
                            else None
                        ),
                        "reason": (
                            None
                            if sig_valid
                            else "SHA-256 digest does not match ElGamal signature."
                        ),
                    },
                )
            except Exception as exc:
                self._send_json(
                    200,
                    {
                        "engine": "python-3.11",
                        "status": "tampered",
                        "crtDurationMs": 0,
                        "aesDecrypted": False,
                        "signatureValid": False,
                        "reason": str(exc),
                    },
                )
            return

        if path == "/api/python/attack/break-test":
            paper = body.get("paper")
            if not paper and body.get("paperId"):
                store = load_store()
                paper = next((p for p in store["papers"] if p["id"] == body["paperId"]), None)
            if not paper:
                self._send_json(404, {"error": "Target paper not found."})
                return
            result = break_test_key_for_paper(paper)
            self._send_json(200, {"testKey": result})
            return

        if path == "/api/python/attack/probe-real":
            pub = body.get("publicKey")
            if not pub and body.get("paperId"):
                store = load_store()
                paper = next((p for p in store["papers"] if p["id"] == body["paperId"]), None)
                if paper:
                    pub = paper["receiverPublicKeySnapshot"]
            if not pub:
                self._send_json(404, {"error": "Target public key not found."})
                return
            max_sec = float(body.get("maxSeconds", 2.0))
            max_sec = max(0.2, min(max_sec, 5.0))
            probe = factor_modulus_pollard_rho(pub["n"], pub["e"], max_seconds=max_sec)
            self._send_json(200, probe)
            return

        if path == "/api/python/attack/start":
            paper_id = body.get("paperId")
            store = load_store()
            paper = next((p for p in store["papers"] if p["id"] == paper_id), None)
            if not paper:
                self._send_json(404, {"error": "Target paper not found."})
                return

            job_id = str(uuid.uuid4())
            stop_event = threading.Event()
            with JOBS_LOCK:
                ATTACK_JOBS[job_id] = {
                    "running": True,
                    "stopEvent": stop_event,
                    "testKey": {"status": "running"},
                    "realKey": {"status": "running", "elapsedSec": 0, "iterations": 0},
                }

            worker = threading.Thread(
                target=run_attack_job, args=(job_id, paper), daemon=True
            )
            worker.start()
            self._send_json(200, {"jobId": job_id})
            return

        if path.startswith("/api/python/attack/") and path.endswith("/stop"):
            job_id = path.split("/")[4]
            with JOBS_LOCK:
                job = ATTACK_JOBS.get(job_id)
                if job:
                    job["stopEvent"].set()
                    job["running"] = False
                    job["realKey"]["status"] = "secure"
            self._send_json(200, {"ok": True})
            return

        if path == "/api/reset-demo":
            save_store({"users": [], "papers": []})
            self._send_json(200, {"ok": True})
            return

        self._send_json(404, {"error": "Not found"})


def main() -> None:
    port = int(os.environ.get("PYTHON_PORT", "5050"))
    server = ThreadingHTTPServer(("127.0.0.1", port), SecureExamHandler)
    print(f"SecureExam Python 3.11 backend listening on http://127.0.0.1:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
