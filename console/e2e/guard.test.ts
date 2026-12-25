// The whole path, with nothing replaced: an agent pays through the MCP server, the guard holds the payment,
// a person decides in a browser, and the guard checks the decision.
import { execFile, spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { promisify } from "node:util";
import type { Page } from "playwright-core";
import { afterAll, beforeAll, expect, it } from "vitest";
import { freePort, openBrowser, startConsole } from "../test/browser.ts";

const repo = join(import.meta.dirname, "../..");
const stops: Array<() => unknown> = [];
let page: Page;
let origin: string;
let env: NodeJS.ProcessEnv;
let sync: string[];

const demo = async (...args: string[]) => (await promisify(execFile)("uv", ["run", "--no-sync", "dpop-demo", ...args], { cwd: repo, env })).stdout.trim();
const call = async (tool: string, args: object) => {
  const { structured, result, ...rest } = JSON.parse(await demo("call", tool, "--json", JSON.stringify(args)));
  return structured ?? result ?? rest;
};

const shown = async (section: string) => {
  const texts = page.locator(`[aria-labelledby=${section}] .copyable code`);
  await texts.first().waitFor();
  return texts.allInnerTexts();
};

beforeAll(async () => {
  const folder = await mkdtemp(join(tmpdir(), "guard-e2e-"));
  stops.push(() => rm(folder, { recursive: true, force: true }));
  const console_ = await startConsole();
  stops.push(console_.stop);
  origin = console_.origin;
  env = {
    ...process.env,
    DPOP_PORT: String(await freePort()),
    GUARD_ENABLED: "1",
    GUARD_MANDATE_DIR: join(folder, "mandates"),
    GUARD_LEDGER_PATH: join(folder, "ledger.db"),
    AUDIT_LOG_PATH: join(folder, "audit.log"),
  };

  const browser = await openBrowser();
  stops.push(() => browser.close());
  page = await browser.newPage();
  page.setDefaultTimeout(8000);
  await page.goto(origin);
  await page.getByRole("button", { name: "Create a key" }).click();

  // The person signs a limit for this agent and connects the guard, as the page tells them.
  await page.getByRole("link", { name: "Guards", exact: true }).click();
  await page.getByLabel("Agent key thumbprint").fill(await demo("mandate", "agent-key"));
  await page.getByRole("button", { name: "Sign this limit" }).click();
  const [install, mandate] = await shown("limit");
  const file = join(folder, "mandate.jws");
  await writeFile(file, mandate!);
  const installed = await demo(...install!.replace("mandate.jws", file).split(" ").slice(1));
  env.GUARD_TRUSTED_ISSUERS = /GUARD_TRUSTED_ISSUERS=(\S+)/.exec(installed)![1];
  await page.getByLabel("Name of the guard").fill("Test");
  await page.getByRole("button", { name: "Make a token" }).click();
  const [token, command] = await shown("connect");
  env.APPROVAL_CONSOLE_TOKEN = token;
  sync = [...command!.split(" ").slice(1), "--once"];

  const server = spawn("uv", ["run", "--no-sync", "dpop-demo", "serve"], { cwd: repo, env, stdio: "ignore", detached: true });
  stops.push(() => process.kill(-server.pid!)); // uv starts Python as its child
  for (let n = 0; n < 50; n++) {
    if (await fetch(`http://127.0.0.1:${env.DPOP_PORT}/`).catch(() => null)) return;
    await sleep(200);
  }
  throw new Error("the payments server did not start");
}, 60_000);
afterAll(async () => {
  for (const stop of stops.reverse()) await stop();
});

async function hold(price: number) {
  const cart = await call("create_cart", { items: [{ sku: "atlas", price }], payee_id: "m1" });
  const pay = () => call("authorize_payment", { cart_id: cart.cart_id, max_amount: 100 });
  expect(await pay()).toMatchObject({ outcome: "needs_approval", status: "pending" });
  await demo(...sync);
  await page.goto(`${origin}/#/`);
  await page.locator(".rows a", { hasText: `${price}.00 USD` }).click();
  return pay;
}
const tag = (text: string) => page.locator(".detail .tag", { hasText: text }).waitFor();

it("pays after the person approves in the browser", async () => {
  const pay = await hold(45);
  await page.getByRole("button", { name: "Approve 45.00 USD" }).click();
  await tag("Approved");
  expect(await pay()).toMatchObject({ status: "pending" }); // the console's word alone pays nothing
  expect(await demo(...sync)).toMatch(/^approved apr-/);
  expect(await pay()).toHaveProperty("receipt");
  await demo(...sync);
  await tag("Paid");
}, 60_000);

it("does not pay after the person refuses", async () => {
  const pay = await hold(30);
  await page.getByRole("button", { name: "Refuse" }).click();
  await tag("Refused");
  expect(await demo(...sync)).toMatch(/^denied apr-/);
  expect(await pay()).toMatchObject({ outcome: "deny", reasons: ["approval_denied"] });
}, 60_000);
