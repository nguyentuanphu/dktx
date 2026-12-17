import { createApp } from './app.js';
import { loadConfig } from './config.js';

async function main(): Promise<void> {
  const config = loadConfig();
  const ctx = createApp(config);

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

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[dktx] Received ${signal}, shutting down gracefully...`);
    void ctx
      .close()
      .then(() => process.exit(0))
      .catch((err) => {
        console.error('[dktx] Shutdown error:', err);
        process.exit(1);
      });
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  if (process.platform === 'win32') {
    process.on('SIGBREAK', () => shutdown('SIGBREAK'));
  }
}

main().catch((err) => {
  console.error('[dktx] Fatal startup error:', err);
  process.exit(1);
});
