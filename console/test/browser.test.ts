// The built page in a real browser, against the real server.
import { spawn } from "node:child_process";
import { mkdir } from "node:fs/promises";
import { createServer, type AddressInfo } from "node:net";
import { once } from "node:events";
import { type Browser, chromium, type Page } from "playwright-core";
import { afterAll, beforeAll, expect, it } from "vitest";
import { verify } from "../shared/jws.ts";
import { MANDATE_TYP } from "../shared/mandate.ts";

const shots = process.env.SCREENSHOTS; // a folder, to look at the pages afterwards
let browser: Browser;
let server: ReturnType<typeof spawn>;
let origin: string;
const faults: string[] = [];

async function freePort() {
  const probe = createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const { port } = probe.address() as AddressInfo;
  probe.close();
  return port;
}

beforeAll(async () => {
  const port = await freePort();
  origin = `http://localhost:${port}`;
  const { DATABASE_URL: _, ...env } = process.env;
  server = spawn("node", ["server/main.ts"], { env: { ...env, PORT: String(port), CONSOLE_ORIGIN: origin }, stdio: ["ignore", "pipe", "inherit"] });
  await once(server.stdout!, "data");
  // GitHub's runners have Chrome. Elsewhere, name any Chromium with CHROME_PATH.
  const { CHROME_PATH: executablePath } = process.env;
  browser = await chromium.launch(executablePath ? { executablePath } : { channel: "chrome" });
  if (shots) await mkdir(shots, { recursive: true });
}, 30_000);
afterAll(async () => {
  await browser?.close();
  server?.kill();
});

async function visitor(options: Parameters<Browser["newContext"]>[0] = {}): Promise<Page> {
  const page = await (await browser.newContext({ viewport: { width: 1280, height: 800 }, ...options })).newPage();
  page.setDefaultTimeout(5000);
  page.on("pageerror", (error) => faults.push(error.message));
  page.on("console", (message) => message.type() === "error" && faults.push(message.text()));
  await page.goto(origin);
  await shoot(page, "welcome");
  await page.getByRole("button", { name: "Create a key" }).click();
  await page.getByRole("heading", { name: "Nothing waits for you" }).waitFor();
  return page;
}
async function shoot(page: Page, name: string) {
  const size = `${page.viewportSize()!.width}${(await page.evaluate(() => matchMedia("(prefers-color-scheme: dark)").matches)) ? "-dark" : ""}`;
  if (shots) await page.screenshot({ path: `${shots}/${name}-${size}.png` });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow, `${name} is wider than the screen`).toBeLessThanOrEqual(0);
}
const status = (page: Page, text: string) => page.locator(".detail .tag", { hasText: text }).waitFor();

it.each([
  ["a desk", {}],
  ["a phone, in the dark", { viewport: { width: 375, height: 740 }, colorScheme: "dark" as const }],
])("lets a person decide at %s", async (_, options) => {
  const page = await visitor(options);
  await shoot(page, "empty");
  await page.getByRole("button", { name: "Add sample payments" }).click();
  await page.getByRole("heading", { name: "Waiting for you" }).waitFor();
  await shoot(page, "queue");
  await page.locator(".rows a", { hasText: "45.00 USD" }).click();
  await expect.poll(() => page.title()).toBe("(3) Approval console");
  await page.locator(".detail h1", { hasText: "45.00 USD" }).waitFor();
  await shoot(page, "payment");
  await page.getByRole("button", { name: "Approve 45.00 USD" }).click();
  await status(page, "Approved");
  await shoot(page, "approved");
  await page.getByRole("button", { name: "Take back the approval" }).click();
  await status(page, "Refused");

  await page.goto(`${origin}/#/`);
  await page.locator(".rows a", { hasText: "Demo Stationery" }).click();
  expect(await page.locator(".detail table").innerText()).toContain("\\u{202e}");
  await page.getByText("What you sign").click();
  await shoot(page, "hostile");
  await page.getByRole("button", { name: "Refuse" }).click();
  await status(page, "Refused");

  await page.getByRole("link", { name: "History" }).click();
  await page.getByRole("cell", { name: "Not valid" }).or(page.getByRole("cell", { name: "Valid" })).first().waitFor();
  expect(await page.locator(".history tbody tr").count()).toBe(3);
  expect(await page.getByRole("cell", { name: "Not valid" }).count()).toBe(0);
  await shoot(page, "history");
  await page.context().close();
}, 60_000);

it("signs a limit, connects a guard and forgets the key", async () => {
  const page = await visitor();
  await page.getByRole("link", { name: "Guards" }).click();
  await page.getByRole("button", { name: "Sign this limit" }).click();
  await page.getByText("The agent's key thumbprint has 43").waitFor();
  await page.getByLabel("Agent key thumbprint").fill("A".repeat(43));
  await page.getByRole("button", { name: "Sign this limit" }).click();
  const [install, mandate] = await page.locator("[aria-labelledby=limit] .copyable code").allInnerTexts();
  const { claims, jkt } = await verify(mandate!, MANDATE_TYP);
  expect(install).toBe(`dpop-demo mandate install mandate.jws --trust ${jkt}`);
  expect(claims).toMatchObject({ iss: jkt, cnf: { jkt: "A".repeat(43) } });

  await page.getByLabel("Name of the guard").fill("Home server");
  await page.getByRole("button", { name: "Make a token" }).click();
  await page.getByText("Not seen yet").waitFor();
  if (shots) await page.screenshot({ path: `${shots}/guards.png`, fullPage: true });
  await page.setViewportSize({ width: 375, height: 740 });
  await shoot(page, "guards");
  await page.getByRole("button", { name: "Disconnect" }).click();
  await page.getByText("Not seen yet").waitFor({ state: "detached" });

  await page.reload(); // the key outlives a reload
  await page.getByRole("button", { name: "Delete this key" }).click();
  await page.getByRole("button", { name: "Delete the key" }).click();
  await page.getByRole("button", { name: "Create a key" }).waitFor();
  await page.context().close();
}, 60_000);

it("does not let a changed cart be approved", async () => {
  const page = await visitor();
  await page.route("**/graphql", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, body: (await response.text()).replaceAll("atlas-of", "bible-of") });
  });
  await page.getByRole("button", { name: "Add sample payments" }).click();
  await page.locator(".rows a", { hasText: "45.00 USD" }).click();
  await page.getByText("not the ones that the guard recorded").waitFor();
  expect(await page.getByRole("button", { name: "Approve" }).isDisabled()).toBe(true);
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await page.context().close();
}, 30_000);

it("runs without a fault and refuses frames and foreign code", async () => {
  expect(faults).toEqual([]);
  const { headers } = await fetch(origin);
  expect(headers.get("content-security-policy")).toMatch("frame-ancestors 'none'");
  expect((await fetch(`${origin}/..%2fpackage.json`)).status).toBe(404);
});
