const path = require('path');
const fs = require('fs');
const http = require('http');
const { spawn, spawnSync, execSync } = require('child_process');

const promptfooDir = path.resolve(__dirname, '..', '.promptfoo');
if (!fs.existsSync(promptfooDir)) {
  fs.mkdirSync(promptfooDir, { recursive: true });
}

const env = {
  ...process.env,
  PROMPTFOO_CONFIG_DIR: promptfooDir,
  PROMPTFOO_CACHE_DIR: path.join(promptfooDir, 'cache'),
  PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION: 'true',
  PROMPTFOO_DISABLE_TELEMETRY: 'true',
  PROMPTFOO_DISABLE_UPDATE: 'true',
};

function checkHealth(url = 'http://127.0.0.1:8000/api/health') {
  return new Promise((resolve) => {
    const req = http.get(url, { timeout: 1000 }, (res) => {
      resolve(res.statusCode === 200);
    });
    req.on('error', () => resolve(false));
    req.on('timeout', () => {
      req.destroy();
      resolve(false);
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForServer(maxWaitMs = 10000) {
  const start = Date.now();
  while (Date.now() - start < maxWaitMs) {
    if (await checkHealth()) {
      return true;
    }
    await sleep(250);
  }
  return false;
}

function killProcessTree(pid) {
  try {
    if (process.platform === 'win32') {
      execSync(`taskkill /pid ${pid} /T /F`, { stdio: 'ignore' });
    } else {
      process.kill(-pid);
    }
  } catch (e) {
    // Ignore error if process already exited
  }
}

async function main() {
  let spawnedServer = null;
  const isRunning = await checkHealth();

  if (!isRunning) {
    console.log('[PromptShield Runner] Local server not detected on port 8000. Auto-starting uvicorn on 127.0.0.1:8000...');
    spawnedServer = spawn(
      'python',
      ['-m', 'uvicorn', 'app.main:app', '--port', '8000', '--host', '127.0.0.1'],
      {
        cwd: path.resolve(__dirname, '..'),
        stdio: 'ignore',
        detached: false,
      }
    );

    const ready = await waitForServer(10000);
    if (!ready) {
      console.error('[PromptShield Runner] ERROR: Timed out waiting for uvicorn server to start.');
      if (spawnedServer && spawnedServer.pid) {
        killProcessTree(spawnedServer.pid);
      }
      process.exit(1);
    }
    console.log('[PromptShield Runner] Server healthy on http://127.0.0.1:8000. Launching test evaluation...');
  } else {
    console.log('[PromptShield Runner] Active server detected on http://127.0.0.1:8000. Launching test evaluation...');
  }

  const mainJs = path.resolve(__dirname, '..', 'node_modules', 'promptfoo', 'dist', 'src', 'main.js');
  const args = [mainJs, ...process.argv.slice(2)];

  const runResult = spawnSync(process.execPath, args, {
    stdio: 'inherit',
    env,
  });

  const resultsJson = path.resolve(__dirname, '..', 'data', 'runs', 'results.json');
  if (fs.existsSync(resultsJson)) {
    console.log('[PromptShield Runner] Ingesting evaluation results into SQLite store (data/promptshield.db)...');
    try {
      const ingestResult = spawnSync('python', ['-m', 'app.shield.ingest', resultsJson], {
        cwd: path.resolve(__dirname, '..'),
        stdio: 'inherit',
      });
      if (ingestResult.status === 0) {
        console.log('[PromptShield Runner] Evidence recording complete.');
      }
    } catch (ingestErr) {
      console.warn('[PromptShield Runner] Ingestion warning:', ingestErr.message);
    }
  }

  if (spawnedServer && spawnedServer.pid) {
    console.log('[PromptShield Runner] Shutting down auto-started local server...');
    killProcessTree(spawnedServer.pid);
  }

  process.exit(runResult.status !== null ? runResult.status : 0);
}

main().catch((err) => {
  console.error('[PromptShield Runner] Fatal error:', err);
  process.exit(1);
});
