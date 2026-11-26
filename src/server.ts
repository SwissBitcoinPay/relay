// Entry point: configuration from the environment, listen, graceful stop on SIGTERM/SIGINT.
import { buildApp } from "./app.ts";
import { loadConfig } from "./config.ts";
import { log } from "./log.ts";

const config = loadConfig();
const relay = await buildApp(config);
await relay.app.listen({ port: config.port, host: "0.0.0.0" });
log({ event: "listening", port: config.port, publicHost: config.publicHost });

let stopping = false;
const stop = async () => {
  if (stopping) return;
  stopping = true;
  await relay.close();
  log({ event: "stopped" });
  process.exit(0);
};
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
