import { createServer } from "node:http";
import { openMemory, openPostgres } from "./db.ts";
import { createApi } from "./graphql.ts";
import { Store } from "./store.ts";

const port = Number(process.env.PORT ?? 4000);
const origin = process.env.CONSOLE_ORIGIN ?? `http://localhost:${port}`;
const url = process.env.DATABASE_URL;
if (!url) console.warn("DATABASE_URL is not set. Data stays in memory and is gone after a restart.");

const db = url ? await openPostgres(url) : await openMemory();
const api = createApi(new Store(db, origin), origin);
const MAX_BODY_BYTES = 8_000_000; // 100 requests with 64 KB of cart lines each, and some room

const server = createServer((request, response) => {
  if (Number(request.headers["content-length"] ?? 0) > MAX_BODY_BYTES || request.headers["transfer-encoding"]) {
    response.writeHead(413).end();
    return;
  }
  void api(request, response);
});
server.listen(port, () => console.log(`console on ${origin}`));

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.once(signal, () => server.close(() => void db.close()).closeAllConnections());
}
