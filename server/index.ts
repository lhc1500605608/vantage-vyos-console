import { createApplication } from './app';
import { loadConfig } from './config';
import { resolveDataKeyMaterialDetailed } from './key-provider';

async function main(): Promise<void> {
  const config = loadConfig();
  // Resolve the provider before createApplication so Vault, MFA and stacks all receive the same material.
  const dataKey = await resolveDataKeyMaterialDetailed();
  config.vantageDataKey = dataKey.material;
  if (dataKey.material !== null) process.stdout.write(`[vantage] data key source: ${dataKey.source}\n`);
  const application = await createApplication(config);
  const server = application.app.listen(config.port, config.host, () => {
    const shownHost = config.host === '0.0.0.0' || config.host === '::' ? '127.0.0.1' : config.host;
    process.stdout.write(
      `\n  Vantage · VyOS Console\n  mode: ${config.mode}${config.mode === 'demo' ? ' (simulated router — no real device is touched)' : ' (live VyOS API)'}\n  url:  http://${shownHost}:${config.port}\n  data: ${config.dbPath}\n\n`,
    );
  });
  server.on('error', (error) => {
    process.stderr.write(`[vantage] HTTP server error: ${error.message}\n`);
    process.exitCode = 1;
  });

  let stopping = false;
  const shutdown = (): void => {
    if (stopping) return;
    stopping = true;
    server.close(() => {
      application.close().finally(() => process.exit(0));
    });
    setTimeout(() => process.exit(1), 5000).unref();
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((error: unknown) => {
  process.stderr.write(`[vantage] failed to start: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
