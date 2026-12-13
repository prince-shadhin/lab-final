import { ChildProcess, spawn } from 'node:child_process';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';

const PYTHON_PORT = Number(process.env.PYTHON_PORT) || 5050;
const PYTHON_BASE_URL = `http://127.0.0.1:${PYTHON_PORT}`;

let pythonProcess: ChildProcess | null = null;

function startPythonBackend(): ChildProcess {
  const scriptPath = path.resolve(process.cwd(), 'python', 'server.py');
  const child = spawn('python3', [scriptPath], {
    env: { ...process.env, PYTHON_PORT: String(PYTHON_PORT) },
    stdio: 'inherit',
  });

  child.on('exit', (code, signal) => {
    if (code !== 0 && signal !== 'SIGTERM' && signal !== 'SIGINT') {
      console.error(`Python backend exited unexpectedly (code=${code}, signal=${signal})`);
    }
  });

  return child;
}

async function waitForPythonReady(maxAttempts = 40): Promise<void> {
  for (let i = 0; i < maxAttempts; i++) {
    try {
      const res = await fetch(`${PYTHON_BASE_URL}/api/health`);
      if (res.ok) return;
    } catch {
      // Wait for Python HTTP server startup
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('Python backend failed to become ready in time');
}

async function startServer() {
  pythonProcess = startPythonBackend();
  await waitForPythonReady();

  const cleanup = () => {
    if (pythonProcess && !pythonProcess.killed) {
      pythonProcess.kill('SIGTERM');
    }
  };
  process.on('SIGINT', () => {
    cleanup();
    process.exit(0);
  });
  process.on('SIGTERM', () => {
    cleanup();
    process.exit(0);
  });
  process.on('exit', cleanup);

  const app = express();

  // Proxy all /api/* requests directly to the Python 3.11 backend
  app.use('/api', express.raw({ type: '*/*', limit: '20mb' }), async (req, res) => {
    try {
      const targetUrl = `${PYTHON_BASE_URL}${req.originalUrl}`;
      const hasBody = !['GET', 'HEAD'].includes(req.method.toUpperCase());
      const upstream = await fetch(targetUrl, {
        method: req.method,
        headers: {
          'Content-Type': req.headers['content-type'] || 'application/json',
        },
        body: hasBody && Buffer.isBuffer(req.body) ? new Uint8Array(req.body) : undefined,
      });

      const responseBuffer = Buffer.from(await upstream.arrayBuffer());
      res.status(upstream.status);
      const contentType = upstream.headers.get('content-type');
      if (contentType) {
        res.setHeader('Content-Type', contentType);
      }
      res.send(responseBuffer);
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Python backend proxy error',
      });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`SecureExam listening on http://0.0.0.0:${port} (proxying /api to Python on ${PYTHON_PORT})`);
  });
}

startServer();
