// PostgreSQL behind a small interface: `pg` in production, PGlite (PostgreSQL in WebAssembly) for tests and a quick start.
import { readFile } from "node:fs/promises";

export interface Db {
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  /** Everything in `work` commits together, or nothing does. */
  transaction<T>(work: (db: Db) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

const schema = () => readFile(new URL("schema.sql", import.meta.url), "utf8");

export async function openPostgres(url: string): Promise<Db> {
  const { default: pg } = await import("pg");
  // Money and times fit a JavaScript number: the guard limits a cart to 10^12 cents.
  const types = { getTypeParser: (oid: number, format?: "text") => (oid === 20 ? Number : pg.types.getTypeParser(oid, format)) };
  const pool = new pg.Pool({ connectionString: url, types: types as never, max: 10 });
  pool.on("error", (error) => console.error("database connection lost:", error.message));
  await pool.query(await schema());
  const wrap = (client: { query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[] }> }) => ({
    query: async <T>(sql: string, params?: unknown[]) => (await client.query(sql, params)).rows as T[],
  });
  return {
    ...wrap(pool),
    async transaction(work) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const inner: Db = { ...wrap(client), transaction: (nested) => nested(inner), close: async () => {} };
        const result = await work(inner);
        await client.query("COMMIT");
        return result;
      } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        throw error;
      } finally {
        client.release();
      }
    },
    close: () => pool.end(),
  };
}

export async function openMemory(): Promise<Db> {
  const { PGlite } = await import("@electric-sql/pglite");
  const lite = await PGlite.create();
  await lite.exec(await schema());
  return {
    query: async <T>(sql: string, params?: unknown[]) => (await lite.query<T>(sql, params)).rows,
    transaction: (work) =>
      lite.transaction((tx) => {
        const inner: Db = {
          query: async <T>(sql: string, params?: unknown[]) => (await tx.query<T>(sql, params)).rows,
          transaction: (nested) => nested(inner),
          close: async () => {},
        };
        return work(inner);
      }),
    close: () => lite.close(),
  };
}
