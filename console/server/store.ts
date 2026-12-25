// What the console knows, and the only ways to change it.
// It relays. A row here pays nothing: the guard checks each signed statement again.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { decisionId, type Facts, linesMatch, LOGIN_TYP, readDecision, type Verdict } from "../shared/decision.ts";
import { StatementError, verify } from "../shared/jws.ts";
import type { Db } from "./db.ts";
import { samples } from "./samples.ts";

export type Status = "pending" | "approved" | "denied" | "expired" | "paid";

export interface Request extends Facts {
  owner_jkt: string;
  approval_id: string;
  status: Status;
  payee_name: string;
  items_json: string;
  reasons: string[];
  expires_at: number;
  received_at: number;
  sample: boolean;
}

export interface Decision {
  seq: number;
  approval_id: string;
  verdict: Verdict;
  statement: string;
  decided_at: number;
}

export interface Bridge {
  id: number;
  label: string;
  created_at: number;
  seen_at: number | null;
}

/** One request as the guard reports it. */
export type Report = Omit<Request, "owner_jkt" | "received_at" | "sample">;

/** The text is for the person or the bridge. Anything else is a fault and stays in the server log. */
export class ConsoleError extends Error {}

const SESSION_SECONDS = 12 * 3600;
const CHALLENGE_SECONDS = 120;
const KEEP_SAMPLES_SECONDS = 24 * 3600;
const MAX_OPEN = 100;
const MAX_BRIDGES = 10;
const MAX_ITEMS_CHARS = 64_000;
const JKT = /^[A-Za-z0-9_-]{43}$/;

const hash = (token: string) => createHash("sha256").update(token).digest("base64url");
const newToken = () => randomBytes(32).toString("base64url");
const held = (r: Request | Report, issuer_jkt: string) => ({ approval_id: r.approval_id, issuer_jkt, facts: r, expires_at: r.expires_at });

export class Store {
  private db: Db;
  private origin: string;
  private secret: Buffer;
  readonly now: () => number;

  constructor(db: Db, origin: string, options: { secret?: Buffer; now?: () => number } = {}) {
    this.db = db;
    this.origin = origin;
    this.secret = options.secret ?? randomBytes(32);
    this.now = options.now ?? (() => Math.floor(Date.now() / 1000));
  }

  // --- who is asking ------------------------------------------------------- //
  /** Holds its own deadline and a MAC, so asking for one stores nothing. */
  challenge(): string {
    const body = `${this.now() + CHALLENGE_SECONDS}.${randomBytes(16).toString("base64url")}`;
    return `${body}.${this.mac(body)}`;
  }

  private mac(body: string): string {
    return createHmac("sha256", this.secret).update(body).digest("base64url");
  }

  async login(statement: string): Promise<{ token: string; owner_jkt: string; max_age: number }> {
    const { claims, jkt } = await verify(statement, LOGIN_TYP);
    if (claims.iss !== jkt || claims.aud !== this.origin) throw new ConsoleError("This login is for another site.");
    const challenge = String(claims.nonce);
    const [deadline = "", random = "", mac = ""] = challenge.split(".");
    const expected = Buffer.from(this.mac(`${deadline}.${random}`));
    const given = Buffer.from(mac);
    const now = this.now();
    if (given.length !== expected.length || !timingSafeEqual(given, expected) || now >= Number(deadline)) {
      throw new ConsoleError("The login took too long. Try again.");
    }
    const token = newToken();
    await this.db.transaction(async (db) => {
      await db.query("DELETE FROM used_challenges WHERE expires_at <= $1", [now]);
      await db.query("DELETE FROM sessions WHERE expires_at <= $1", [now]);
      const used = await db.query("INSERT INTO used_challenges VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING 1", [challenge, Number(deadline)]);
      if (!used.length) throw new ConsoleError("This login was already used.");
      await db.query("INSERT INTO sessions VALUES ($1, $2, $3)", [hash(token), jkt, now + SESSION_SECONDS]);
    });
    return { token, owner_jkt: jkt, max_age: SESSION_SECONDS };
  }

  async sessionOwner(token: string | undefined): Promise<string | null> {
    if (!token) return null;
    const [row] = await this.db.query<{ owner_jkt: string }>("SELECT owner_jkt FROM sessions WHERE token_hash = $1 AND expires_at > $2", [hash(token), this.now()]);
    return row?.owner_jkt ?? null;
  }

  async logout(token: string | undefined): Promise<void> {
    if (token) await this.db.query("DELETE FROM sessions WHERE token_hash = $1", [hash(token)]);
  }

  // --- what the person sees and decides ------------------------------------ //
  async requests(owner: string): Promise<Request[]> {
    const rows = await this.db.query<Request>("SELECT * FROM requests WHERE owner_jkt = $1 ORDER BY received_at DESC, approval_id LIMIT 200", [owner]);
    return rows.map((r) => this.current(r));
  }

  async request(owner: string, approval_id: string, db: Db = this.db): Promise<Request | null> {
    const [row] = await db.query<Request>("SELECT * FROM requests WHERE owner_jkt = $1 AND approval_id = $2", [owner, approval_id]);
    return row ? this.current(row) : null;
  }

  /** The deadline counts, also when nobody has written it down yet. */
  private current(r: Request): Request {
    const open = r.status === "pending" || r.status === "approved";
    return open && this.now() >= r.expires_at ? { ...r, status: "expired" } : r;
  }

  async decisions(owner: string): Promise<Decision[]> {
    return this.db.query<Decision>("SELECT seq, approval_id, verdict, statement, decided_at FROM decisions WHERE owner_jkt = $1 ORDER BY seq DESC LIMIT 200", [owner]);
  }

  async decide(owner: string, statement: string): Promise<Request> {
    const id = await decisionId(statement);
    return this.db.transaction(async (db) => {
      const found = await this.request(owner, id, db);
      if (!found) throw new ConsoleError("There is no such request.");
      const verdict = await readDecision(statement, held(found, owner), this.now());
      const before = verdict === "approve" ? ["pending"] : ["pending", "approved"];
      // One conditional UPDATE: of two devices or tabs deciding at once, one gets no row.
      const changed = await db.query(
        "UPDATE requests SET status = $1 WHERE owner_jkt = $2 AND approval_id = $3 AND expires_at > $4 AND status = ANY($5) RETURNING 1",
        [verdict === "approve" ? "approved" : "denied", owner, id, this.now(), before],
      );
      if (!changed.length) throw new ConsoleError(`This request is already ${found.status}.`);
      await db.query("INSERT INTO decisions (owner_jkt, approval_id, verdict, statement, decided_at) VALUES ($1, $2, $3, $4, $5)", [owner, id, verdict, statement, this.now()]);
      return (await this.request(owner, id, db))!;
    });
  }

  /** Requests from a made-up agent, so that a visitor can try the console without a guard. */
  async addSamples(owner: string): Promise<Request[]> {
    const now = this.now();
    await this.db.query("DELETE FROM requests WHERE sample AND received_at < $1", [now - KEEP_SAMPLES_SECONDS]);
    await this.db.transaction(async (db) => {
      await this.lockOwner(db, owner);
      for (const report of await samples(now)) await this.insert(db, owner, report, true);
    });
    return this.requests(owner);
  }

  // --- the guard's side ---------------------------------------------------- //
  async createBridge(owner: string, label: string): Promise<{ token: string; bridge: Bridge }> {
    const name = label.trim().slice(0, 60);
    if (!name) throw new ConsoleError("Give the guard a name.");
    const token = newToken();
    return this.db.transaction(async (db) => {
      await this.lockOwner(db, owner);
      if ((await this.bridges(owner, db)).length >= MAX_BRIDGES) throw new ConsoleError(`You can connect ${MAX_BRIDGES} guards at most.`);
      const [bridge] = await db.query<Bridge>(
        "INSERT INTO bridges (owner_jkt, token_hash, label, created_at) VALUES ($1, $2, $3, $4) RETURNING id, label, created_at, seen_at",
        [owner, hash(token), name, this.now()],
      );
      return { token, bridge: bridge! };
    });
  }

  bridges(owner: string, db: Db = this.db): Promise<Bridge[]> {
    return db.query<Bridge>("SELECT id, label, created_at, seen_at FROM bridges WHERE owner_jkt = $1 ORDER BY id", [owner]);
  }

  async removeBridge(owner: string, id: number): Promise<void> {
    await this.db.query("DELETE FROM bridges WHERE owner_jkt = $1 AND id = $2", [owner, id]);
  }

  async bridgeOwner(token: string | undefined): Promise<string | null> {
    if (!token) return null;
    const [row] = await this.db.query<{ owner_jkt: string }>("UPDATE bridges SET seen_at = $2 WHERE token_hash = $1 RETURNING owner_jkt", [hash(token), this.now()]);
    return row?.owner_jkt ?? null;
  }

  /**
   * Take the guard's view of its requests, and return the signed decisions it does not have yet.
   * Sending the same reports again is safe, so the bridge keeps no state of its own.
   */
  async report(owner: string, reports: Report[]): Promise<Decision[]> {
    if (reports.length > MAX_OPEN) throw new ConsoleError(`Send ${MAX_OPEN} requests at most.`);
    for (const r of reports) await checkReport(r);
    return this.db.transaction(async (db) => {
      await this.lockOwner(db, owner);
      const missing: Decision[] = [];
      for (const r of reports) {
        const known = await this.request(owner, r.approval_id, db);
        if (!known) {
          await this.insert(db, owner, r, false);
          continue;
        }
        const names = ["cart_id", "items_hash", "amount_minor", "currency", "payee_id", "agent_jkt", "mandate_id", "expires_at"] as const;
        if (names.some((n) => known[n] !== r[n])) throw new ConsoleError(`${r.approval_id} has other facts than before.`);
        if (["paid", "expired", "denied"].includes(r.status)) {
          await db.query("UPDATE requests SET status = $3 WHERE owner_jkt = $1 AND approval_id = $2", [owner, r.approval_id, r.status]);
        } else {
          const verdict = known.status === "approved" ? "approve" : known.status === "denied" ? "deny" : null;
          const guardHas = r.status === "approved" ? "approve" : null;
          if (verdict && verdict !== guardHas) {
            missing.push(...(await db.query<Decision>("SELECT seq, approval_id, verdict, statement, decided_at FROM decisions WHERE owner_jkt = $1 AND approval_id = $2 AND verdict = $3", [owner, r.approval_id, verdict])));
          }
        }
      }
      return missing;
    });
  }

  private async insert(db: Db, owner: string, r: Report, sample: boolean): Promise<void> {
    const [open] = await db.query<{ n: number }>("SELECT count(*)::int AS n FROM requests WHERE owner_jkt = $1 AND status = 'pending' AND expires_at > $2", [owner, this.now()]);
    if (r.status === "pending" && open!.n >= MAX_OPEN) throw new ConsoleError("Too many requests already wait for this person.");
    const row = {
      owner_jkt: owner,
      approval_id: r.approval_id,
      status: r.status,
      cart_id: r.cart_id,
      items_hash: r.items_hash,
      amount_minor: r.amount_minor,
      currency: r.currency,
      payee_id: r.payee_id,
      agent_jkt: r.agent_jkt,
      mandate_id: r.mandate_id,
      payee_name: r.payee_name,
      items_json: r.items_json,
      reasons: JSON.stringify(r.reasons),
      expires_at: r.expires_at,
      received_at: this.now(),
      sample,
    };
    const names = Object.keys(row);
    await db.query(`INSERT INTO requests (${names.join(", ")}) VALUES (${names.map((_, n) => `$${n + 1}`).join(", ")})`, Object.values(row));
  }

  /** One writer per owner, so that two calls cannot both pass a limit. */
  private async lockOwner(db: Db, owner: string): Promise<void> {
    await db.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [owner]);
  }
}

async function checkReport(r: Report): Promise<void> {
  const short = [r.cart_id, r.payee_id, r.mandate_id, r.payee_name];
  const problem =
    !/^apr-[0-9a-f]{16}$/.test(r.approval_id) ? "approval_id"
    : !Number.isSafeInteger(r.amount_minor) || r.amount_minor <= 0 ? "amount_minor"
    : !/^[A-Z]{3}$/.test(r.currency) ? "currency"
    : !JKT.test(r.agent_jkt) || !JKT.test(r.items_hash) ? "agent_jkt or items_hash"
    : !Number.isSafeInteger(r.expires_at) ? "expires_at"
    : short.some((s) => !s || s.length > 200 || s.includes("\0")) ? "a name or id"
    : r.reasons.length > 20 || r.reasons.some((s) => s.length > 500 || s.includes("\0")) ? "reasons"
    : r.items_json.length > MAX_ITEMS_CHARS || !(await linesMatch(r.items_json, r.items_hash)) ? "items_json"
    : null;
  if (problem) throw new ConsoleError(`${r.approval_id.slice(0, 20)}: bad ${problem}.`);
}

export { StatementError };
