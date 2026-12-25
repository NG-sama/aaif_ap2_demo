import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { signDecision, type Verdict } from "../shared/decision.ts";
import type { Signer } from "../shared/jws.ts";
import { createApi } from "../server/graphql.ts";
import type { Report } from "../server/store.ts";
import { createSigner, held, loginStatement, NOW, openStore, ORIGIN, report } from "./helpers.ts";

const { db, store, clock } = await openStore();
const api = createApi(store, ORIGIN);
let person: Device;
let other: Device;

/** A browser: it keeps its cookie and sends its origin. */
class Device {
  cookie = "";
  signer: Signer;
  constructor(signer: Signer) {
    this.signer = signer;
  }
  async ask(query: string, variables: object = {}, headers: Record<string, string> = {}) {
    const response = await api.fetch(`${ORIGIN}/graphql`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: ORIGIN, cookie: this.cookie, ...headers },
      body: JSON.stringify({ query, variables }),
    });
    const cookie = response.headers.get("set-cookie");
    if (cookie) this.cookie = cookie.split(";")[0]!;
    if (response.status === 403) return { status: 403 } as never;
    return (await response.json()) as { data?: any; errors?: Array<{ message: string; extensions?: { code?: string } }>; status?: number };
  }
  async login() {
    const { data } = await this.ask("mutation { challenge }");
    return this.ask("mutation ($s: String!) { login(statement: $s) { jkt } }", { s: await loginStatement(this.signer, data.challenge) });
  }
  async connect(): Promise<string> {
    return (await this.ask('mutation { createBridge(label: "laptop") { token } }')).data.createBridge.token;
  }
  async decide(r: Report, verdict: Verdict, now = NOW) {
    const s = await signDecision(this.signer, held(r, this.signer.jkt), verdict, r.items_json, now);
    return this.ask("mutation ($s: String!) { decide(statement: $s) { id status } }", { s });
  }
}

const camel = (r: Report) =>
  Object.fromEntries(Object.entries(r).map(([k, v]) => [k.replace(/_(.)/g, (_, c: string) => c.toUpperCase()), k === "status" ? String(v).toUpperCase() : v]));
const send = (token: string, ...requests: Report[]) =>
  person.ask("mutation ($r: [ReportInput!]!) { report(requests: $r) { requestId verdict statement } }", { r: requests.map(camel) }, { authorization: `Bearer ${token}` });
const statuses = async (device: Device) =>
  Object.fromEntries((await device.ask("{ requests { id status } }")).data.requests.map((r: { id: string; status: string }) => [r.id, r.status]));

beforeAll(async () => {
  [person, other] = [new Device(await createSigner()), new Device(await createSigner())];
  await person.login();
  await other.login();
});
beforeEach(() => void (clock.now = NOW));
afterAll(() => db.close());

describe("login", () => {
  it("gives a session that a script cannot read", async () => {
    expect((await person.ask("{ me { jkt } }")).data.me.jkt).toBe(person.signer.jkt);
    const device = new Device(await createSigner());
    const { challenge } = (await device.ask("mutation { challenge }")).data;
    const response = await api.fetch(`${ORIGIN}/graphql`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ query: "mutation ($s: String!) { login(statement: $s) { jkt } }", variables: { s: await loginStatement(device.signer, challenge) } }),
    });
    expect(response.headers.get("set-cookie")).toMatch(/HttpOnly; SameSite=Strict/);
  });

  it("refuses a used, late, invented or foreign challenge", async () => {
    const login = async (s: string) => (await person.ask("mutation ($s: String!) { login(statement: $s) { jkt } }", { s })).errors?.[0]?.message;
    const once = await loginStatement(person.signer, store.challenge());
    expect(await login(once)).toBeUndefined();
    expect(await login(once)).toMatch("already used");
    expect(await login(await loginStatement(person.signer, `${NOW + 60}.x.y`))).toMatch("too long");
    expect(await login(await loginStatement(person.signer, store.challenge(), { aud: "http://evil.test" }))).toMatch("another site");
    expect(await login(await loginStatement(person.signer, store.challenge(), { iss: other.signer.jkt }))).toMatch("another site");
    const late = await loginStatement(person.signer, store.challenge());
    clock.now += 120;
    expect(await login(late)).toMatch("too long");
  });

  it("ends at logout", async () => {
    const device = new Device(person.signer);
    await device.login();
    const old = device.cookie;
    await device.ask("mutation { logout }");
    device.cookie = old;
    expect((await device.ask("{ me { jkt } }")).data.me).toBeNull();
    expect((await device.ask("{ requests { id } }")).errors?.[0]?.extensions?.code).toBe("UNAUTHENTICATED");
  });

  it("refuses another site and a GET", async () => {
    expect((await person.ask("{ me { jkt } }", {}, { origin: "http://evil.test" })).status).toBe(403);
    expect((await api.fetch(`${ORIGIN}/graphql?query={me{jkt}}`)).status).toBe(403);
  });
});

describe("deciding", () => {
  it.each([["approve", "APPROVED"], ["deny", "DENIED"]] as const)("keeps a signed %s and hands it to the guard", async (verdict, status) => {
    const [token, r] = [await person.connect(), await report()];
    expect((await send(token, r)).data.report).toEqual([]);
    expect((await person.decide(r, verdict)).data.decide.status).toBe(status);

    const [given] = (await send(token, r)).data.report;
    expect(given).toMatchObject({ requestId: r.approval_id, verdict: verdict.toUpperCase() });
    expect((await send(token, r)).data.report).toHaveLength(1); // until the guard has it
    const decided = { ...r, status: verdict === "approve" ? "approved" : "denied" } as Report;
    expect((await send(token, decided)).data.report).toEqual([]);

    const [entry] = (await person.ask("{ history { requestId verdict statement request { amountMinor payeeName } } }")).data.history;
    expect(entry).toMatchObject({ statement: given.statement, request: { amountMinor: 4500, payeeName: "Demo Books" } });
  });

  it("can take back an approval, and not a denial", async () => {
    const [token, r] = [await person.connect(), await report()];
    await send(token, r);
    await person.decide(r, "approve");
    expect((await person.decide(r, "deny")).data.decide.status).toBe("DENIED");
    expect((await send(token, { ...r, status: "approved" })).data.report[0].verdict).toBe("DENY");
    expect((await person.decide(r, "approve")).errors?.[0]?.message).toMatch("already denied");
  });

  it("lets one of several decisions at once win", async () => {
    const r = await report();
    await send(await person.connect(), r);
    const results = await Promise.all(Array.from({ length: 5 }, () => person.decide(r, "approve")));
    expect(results.filter((x) => x.data?.decide).length).toBe(1);
  });

  it("refuses a decision that somebody else signed", async () => {
    const r = await report();
    await send(await person.connect(), r);
    expect((await other.decide(r, "approve")).errors?.[0]?.message).toMatch("no such request");
    const s = await signDecision(other.signer, held(r, other.signer.jkt), "approve", r.items_json, NOW);
    const answer = await person.ask("mutation ($s: String!) { decide(statement: $s) { id } }", { s });
    expect(answer.errors?.[0]?.message).toMatch("not signed by the key");
  });

  it("refuses a decision after the deadline", async () => {
    const r = await report();
    await send(await person.connect(), r);
    const late = await signDecision(person.signer, held({ ...r, expires_at: NOW + 9000 }, person.signer.jkt), "approve", r.items_json, NOW);
    clock.now = NOW + 900;
    expect((await person.ask("mutation ($s: String!) { decide(statement: $s) { id } }", { s: late })).errors?.[0]?.message).toMatch("already expired");
    expect((await statuses(person))[r.approval_id]).toBe("EXPIRED");
  });
});

describe("the bridge", () => {
  it("only reports, and only for its owner", async () => {
    const [token, r] = [await person.connect(), await report()];
    await send(token, r);
    expect((await statuses(person))[r.approval_id]).toBe("PENDING");
    expect((await statuses(other))[r.approval_id]).toBeUndefined();
    const bridge = { authorization: `Bearer ${token}`, cookie: "" };
    expect((await person.ask("{ requests { id } }", {}, bridge)).errors?.[0]?.extensions?.code).toBe("UNAUTHENTICATED");
  });

  it("stops working when the person removes it", async () => {
    const token = await person.connect();
    for (const { id } of (await person.ask("{ me { bridges { id } } }")).data.me.bridges) await person.ask("mutation ($id: ID!) { removeBridge(id: $id) }", { id });
    expect((await send(token)).errors?.[0]?.extensions?.code).toBe("UNAUTHENTICATED");
  });

  it("cannot change the facts of a request that is already here", async () => {
    const [token, r] = [await person.connect(), await report()];
    await send(token, r);
    expect((await send(token, { ...r, amount_minor: 1 })).errors?.[0]?.message).toMatch("other facts");
  });

  it("shows what the guard did afterwards", async () => {
    const [token, r] = [await person.connect(), await report()];
    await send(token, r);
    await person.decide(r, "approve");
    await send(token, { ...r, status: "paid" });
    expect((await statuses(person))[r.approval_id]).toBe("PAID");
  });

  it.each([
    ["approval_id", { approval_id: "../x" }],
    ["amount_minor", { amount_minor: 0.5 }],
    ["currency", { currency: "usd" }],
    ["items_json", { items_hash: "B".repeat(43) }],
    ["a name or id", { payee_name: "" }],
    ["a name or id", { payee_id: "a\0" }],
    ["reasons", { reasons: ["x".repeat(501)] }],
  ])("refuses a report with a bad %s", async (name, over) => {
    expect((await send(await person.connect(), await report(over))).errors?.[0]?.message).toMatch(`bad ${name}`);
    for (const { id } of (await person.ask("{ me { bridges { id } } }")).data.me.bridges) await person.ask("mutation ($id: ID!) { removeBridge(id: $id) }", { id });
  });

  it("cannot flood the person", async () => {
    const device = new Device(await createSigner());
    await device.login();
    const token = await device.connect();
    await send(token, ...(await Promise.all(Array.from({ length: 100 }, () => report()))));
    expect((await send(token, await report())).errors?.[0]?.message).toMatch("Too many");
  });
});

it("gives a visitor samples to decide, for a day", async () => {
  const device = new Device(await createSigner());
  await device.login();
  const { data } = await device.ask("mutation { addSamples { id status sample } }");
  expect(data.addSamples).toHaveLength(3);
  const r = (await store.request(device.signer.jkt, data.addSamples[0].id))!;
  expect((await device.decide(r, "approve")).data.decide.status).toBe("APPROVED");
  clock.now += 24 * 3600 + 1;
  await store.addSamples(other.signer.jkt);
  expect(await store.requests(device.signer.jkt)).toEqual([]);
});

it("tells a caller nothing about a fault", async () => {
  const broken = createApi({ sessionOwner: () => Promise.reject(new Error("secret detail")) } as never, ORIGIN);
  const response = await broken.fetch(`${ORIGIN}/graphql`, { method: "POST", headers: { "content-type": "application/json" }, body: '{"query":"{ requests { id } }"}' });
  expect(await response.text()).not.toMatch("secret detail");
});
