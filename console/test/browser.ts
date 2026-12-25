import { spawn } from "node:child_process";
import { once } from "node:events";
import { type AddressInfo, createServer } from "node:net";
import { chromium } from "playwright-core";

export async function freePort(): Promise<number> {
  const probe = createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const { port } = probe.address() as AddressInfo;
  probe.close();
  return port;
}

/** The real console on a free port, with its data in memory. */
export async function startConsole() {
  const port = await freePort();
  const origin = `http://localhost:${port}`;
  const { DATABASE_URL: _, ...env } = process.env;
  const server = spawn("node", ["server/main.ts"], { env: { ...env, PORT: String(port), CONSOLE_ORIGIN: origin }, stdio: ["ignore", "pipe", "inherit"] });
  await once(server.stdout, "data");
  return { origin, stop: () => server.kill() };
}

/** GitHub's runners have Chrome. Elsewhere, name any Chromium with CHROME_PATH. */
export function openBrowser() {
  const { CHROME_PATH: executablePath } = process.env;
  return chromium.launch(executablePath ? { executablePath } : { channel: "chrome" });
}
