# Approval console

A web service where a person approves or refuses the payments that the [spend guard](../README.md) holds.
This folder has the API. The web page comes next.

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
pnpm start      # http://localhost:4000/graphql, data in memory
pnpm test
```

| Variable | Default | Use |
|---|---|---|
| `DATABASE_URL` | none | A PostgreSQL server. Without it, data is gone after a restart |
| `CONSOLE_ORIGIN` | `http://localhost:4000` | The address in the browser. Logins are bound to it. Use `https` in public |
| `PORT` | `4000` | Where the server listens |

The tests use PGlite, which is PostgreSQL compiled to WebAssembly. To run them on a real, empty server, set
`TEST_DATABASE_URL`.

## Who can do what

| Caller | Shows | Can do |
|---|---|---|
| The person's device | A signature over a text that works once | See its own requests, decide, connect and remove guards |
| A guard | A token that the person made | Report its held payments, and collect decisions about them |

## Layout

- `shared/`: signing and checking, for the browser and the server. `../tests/vectors/` holds statements that
  both this code and the Python guard must accept.
- `server/graphql.ts`: the schema, sessions and the check of the `Origin` header.
- `server/store.ts`: every rule about requests and decisions.
- `server/schema.sql`: the tables.
