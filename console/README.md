# Approval console

A web service where a person approves or refuses the payments that the [spend guard](../README.md) holds.

![One held payment: the amount, the cart lines, the reason, and buttons to approve or refuse](../docs/console.png)

```text
guard ── reports held payments ──▶ console ◀── signs a decision ── the person's device
      ◀── signed decisions ───────
```

The console carries signed statements. It has no key, so it cannot approve anything itself. The guard
checks every statement again. [Decision 17](../docs/DECISIONS.md) has the reasons and the limits.

## Run it

You need Node 24 and pnpm.

```bash
pnpm install
pnpm build
pnpm start      # http://localhost:4000, data in memory
```

Open the page, create a key, and choose "Add sample payments". No guard is needed for that.

To keep the data, run it with PostgreSQL in containers: `docker compose up --build`. This is for one machine.
In public it needs a server that adds `https`, and another database password.

To connect a guard, follow the steps in [usage.md](../docs/usage.md#from-a-phone-or-another-computer).

To change the page, run `pnpm dev:server` and `pnpm dev:web`, and open http://localhost:5173.


| Variable | Default | Use |
|---|---|---|
| `DATABASE_URL` | none | A PostgreSQL server. Without it, data is gone after a restart |
| `CONSOLE_ORIGIN` | `http://localhost:4000` | The address in the browser. Logins are bound to it. Use `https` in public |
| `PORT` | `4000` | Where the server listens |

`pnpm test` builds the page and opens it in Chrome. If Chrome is not installed, set `CHROME_PATH` to a Chromium.
The API tests use PGlite, which is PostgreSQL compiled to WebAssembly. To run those on a real, empty server, set
`TEST_DATABASE_URL`. `pnpm e2e` runs the whole path with the real guard, and needs `uv sync` in the folder above.

## Who can do what

| Caller | Shows | Can do |
|---|---|---|
| The person's device | A signature over a text that works once | See its own requests, decide, connect and remove guards |
| A guard | A token that the person made | Report its held payments, and collect decisions about them |

## Layout

- `shared/`: signing and checking, for the browser and the server. `../tests/vectors/` holds statements that
  both this code and the Python guard must accept.
- `web/`: the page, in React. `text.tsx` handles text that came from an agent.
- `server/static.ts`: serves the built page, with a policy that allows no code from elsewhere.
- `server/graphql.ts`: the schema, sessions and the check of the `Origin` header.
- `server/store.ts`: every rule about requests and decisions.
- `server/schema.sql`: the tables.
