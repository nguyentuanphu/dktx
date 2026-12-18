import { appendFileSync } from 'node:fs';
import path from 'node:path';
import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { restrictSecretFilePermissions } from './security/cryptoVault.js';
import { ensureBootstrapSetupToken } from './security/setupToken.js';

async function main(): Promise<void> {
  const config = loadConfig();
  let ctx: ReturnType<typeof createApp> | null = null;
  let shuttingDown = false;
  const shutdown = (reason: string, exitCode = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[dktx] Shutting down (${reason})...`);
    const closing = ctx ? ctx.close() : Promise.resolve();
    void closing
      .then(() => process.exit(exitCode))
      .catch((err) => {
        console.error('[dktx] Shutdown error:', err);
        process.exit(1);
      });
  };

  ctx = createApp(config, {
    onLocalDataErased: () => {
      // Exit shortly after response flushes so Vault keys do not remain in process RAM.
      setTimeout(() => shutdown('local_data_erased', 0), 150);
    },
  });

  const recovery = await ctx.safetyLocks.recoverOnStartup();
  ctx.syncWorker.start(true);

  await new Promise<void>((resolve, reject) => {
    ctx.server.once('error', reject);
    ctx.server.listen(config.port, config.host, () => {
      ctx.server.off('error', reject);
      resolve();
    });
  });

  console.log(
    `[dktx] Control plane listening on http://${config.host}:${config.port} (RP=${config.rpId}, origin=${config.rpOrigin}, safetyLocksRecovered=${recovery.armed}/${recovery.reverted})`,
  );
  console.log(`[dktx] Open web console at: ${config.rpOrigin}`);

  if (ctx.repos.users.countUsers() === 0) {
    const setupState = ensureBootstrapSetupToken(config.setupTokenPath, 0);
    if (setupState.token) {
      const msg = `[dktx] FIRST-RUN SETUP TOKEN (one-time, stored 0600 at ${config.setupTokenPath}): ${setupState.token}`;
      console.log(msg);
      const bootstrapLogPath = path.join(config.dataDir, 'bootstrap.log');
      appendFileSync(bootstrapLogPath, `${new Date().toISOString()} ${msg}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      restrictSecretFilePermissions(bootstrapLogPath);
    }
  }

  process.on('SIGINT', () => shutdown('SIGINT', 0));
  process.on('SIGTERM', () => shutdown('SIGTERM', 0));
  if (process.platform === 'win32') {
    process.on('SIGBREAK', () => shutdown('SIGBREAK', 0));
  }
}

main().catch((err) => {
  console.error('[dktx] Fatal startup error:', err);
  process.exit(1);
});
