# SecureExam

Confidential exam question paper delivery system powered by a React + Vite frontend and a Python 3.11 cryptographic backend (Miller-Rabin prime generation, RSA-2048 with CRT decryption, ElGamal signatures, AES-256-CTR, and Pollard's rho factorization lab).

[APPLICATION LINK ]( https://secureexam-1007003559676.asia-east1.run.app)

## Local Development

```bash
npm install
npm run dev
```

Or run the standalone Python CLI demonstration:

```bash
python3 python/demo_cli.py
```

## Deploying to Vercel

This repository is pre-configured for Vercel via `vercel.json`, `api/index.py`, and `requirements.txt`:

1. Import the repository into Vercel (Framework Preset: **Vite**).
2. Build Command: `npm run build` | Output Directory: `dist`.
3. All `/api/*` routes execute on Vercel's Python Serverless Function runtime (`/api/index.py`).
4. **Optional persistent storage**: Connect a **Vercel KV / Upstash Redis** integration (`KV_REST_API_URL` and `KV_REST_API_TOKEN`) so public keys and encrypted papers persist across cold starts. Without KV, Vercel falls back to `/tmp/secureexam_data/store.json`.
