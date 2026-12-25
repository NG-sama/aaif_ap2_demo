// The GraphQL API. Resolvers check who is asking and call the store. They hold no other logic.
import { GraphQLError } from "graphql";
import { createSchema, createYoga, type YogaInitialContext } from "graphql-yoga";
import { type Bridge, ConsoleError, type Decision, type Report, type Request, StatementError, type Status, type Store } from "./store.ts";

export const typeDefs = /* GraphQL */ `
  enum Status { PENDING APPROVED DENIED EXPIRED PAID }
  enum Verdict { APPROVE DENY }

  "A payment that the guard holds until a person decides."
  type Request {
    id: ID!
    status: Status!
    "The signed facts. Float, because GraphQL's Int ends at 2^31. All values are whole cents."
    amountMinor: Float!
    currency: String!
    payeeId: String!
    cartId: String!
    itemsHash: String!
    agentJkt: String!
    mandateId: String!
    "Not covered by the signature."
    payeeName: String!
    "The exact text of the cart lines. Hash it and compare with itemsHash before you show it."
    itemsJson: String!
    reasons: [String!]!
    expiresAt: Float!
    receivedAt: Float!
    sample: Boolean!
  }

  type Decision {
    seq: Float!
    requestId: ID!
    verdict: Verdict!
    "The signed statement (JWS). Anyone with the owner's thumbprint can check it."
    statement: String!
    decidedAt: Float!
    request: Request!
  }

  type Bridge { id: ID!, label: String!, createdAt: Float!, seenAt: Float }
  type NewBridge { bridge: Bridge!, "Shown once. The console keeps only a hash." token: String! }
  type Me { jkt: ID!, bridges: [Bridge!]! }

  type Query {
    "Null without a session."
    me: Me
    requests: [Request!]!
    request(id: ID!): Request
    "Every signed decision, newest first."
    history: [Decision!]!
  }

  input ReportInput {
    approvalId: ID!
    status: Status!
    cartId: String!
    itemsHash: String!
    amountMinor: Float!
    currency: String!
    payeeId: String!
    agentJkt: String!
    mandateId: String!
    payeeName: String!
    itemsJson: String!
    reasons: [String!]!
    expiresAt: Float!
  }
  type SignedDecision { requestId: ID!, verdict: Verdict!, statement: String! }

  type Mutation {
    "A text to sign, to show that you hold a key."
    challenge: String!
    login(statement: String!): Me!
    logout: Boolean!
    decide(statement: String!): Request!
    addSamples: [Request!]!
    createBridge(label: String!): NewBridge!
    removeBridge(id: ID!): Boolean!
    "For a guard, with a bridge token. Returns the decisions that the guard does not have yet."
    report(requests: [ReportInput!]!): [SignedDecision!]!
  }
`;

const COOKIE = "console_session";

const showRequest = (r: Request) => ({
  id: r.approval_id,
  status: r.status.toUpperCase(),
  amountMinor: r.amount_minor,
  currency: r.currency,
  payeeId: r.payee_id,
  cartId: r.cart_id,
  itemsHash: r.items_hash,
  agentJkt: r.agent_jkt,
  mandateId: r.mandate_id,
  payeeName: r.payee_name,
  itemsJson: r.items_json,
  reasons: r.reasons,
  expiresAt: r.expires_at,
  receivedAt: r.received_at,
  sample: r.sample,
});
const showBridge = (b: Bridge) => ({ id: b.id, label: b.label, createdAt: b.created_at, seenAt: b.seen_at });
const showDecision = (d: Decision) => ({ seq: d.seq, requestId: d.approval_id, verdict: d.verdict.toUpperCase(), statement: d.statement, decidedAt: d.decided_at });

interface ReportInput {
  approvalId: string; status: string; cartId: string; itemsHash: string; amountMinor: number; currency: string; payeeId: string;
  agentJkt: string; mandateId: string; payeeName: string; itemsJson: string; reasons: string[]; expiresAt: number;
}
const readReport = (r: ReportInput): Report => ({
  approval_id: r.approvalId,
  status: r.status.toLowerCase() as Status,
  cart_id: r.cartId,
  items_hash: r.itemsHash,
  amount_minor: r.amountMinor,
  currency: r.currency,
  payee_id: r.payeeId,
  agent_jkt: r.agentJkt,
  mandate_id: r.mandateId,
  payee_name: r.payeeName,
  items_json: r.itemsJson,
  reasons: r.reasons,
  expires_at: r.expiresAt,
});

export function createApi(store: Store, origin: string) {
  const secure = origin.startsWith("https:");
  const cookie = (request: globalThis.Request) =>
    request.headers.get("cookie")?.split(/;\s*/).find((c) => c.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1);
  const setCookie = (ctx: Context, value: string, maxAge: number) =>
    ctx.reply.set("set-cookie", `${COOKIE}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure ? "; Secure" : ""}`);
  const owner = async (ctx: Context) => {
    const jkt = await store.sessionOwner(cookie(ctx.request));
    if (!jkt) throw refusal("Sign in with this device first.", "UNAUTHENTICATED");
    return jkt;
  };

  interface Context extends YogaInitialContext { reply: Headers }

  return createYoga<object, { reply: Headers }>({
    graphqlEndpoint: "/graphql",
    graphiql: false,
    landingPage: false,
    cors: false,
    logging: "error",
    context: ({ request }) => {
      const reply = new Headers();
      replies.set(request, reply);
      return { reply };
    },
    plugins: [
      {
        onRequest({ request, endResponse, fetchAPI }) {
          // A browser sends Origin with every cross-site POST. SameSite=Strict on the cookie is the second lock.
          const from = request.headers.get("origin");
          if (request.method !== "POST" || (from !== null && from !== origin)) endResponse(new fetchAPI.Response(null, { status: 403 }));
        },
        onResponse({ request, response }) {
          replies.get(request)?.forEach((value, name) => response.headers.append(name, value));
          response.headers.set("cache-control", "no-store");
        },
      },
    ],
    schema: createSchema<Context>({
      typeDefs,
      resolvers: {
        Query: {
          me: async (_, __, ctx) => {
            const jkt = await store.sessionOwner(cookie(ctx.request));
            return jkt && { jkt };
          },
          requests: guarded(async (_, __, ctx) => (await store.requests(await owner(ctx))).map(showRequest)),
          request: guarded(async (_, { id }, ctx) => {
            const found = await store.request(await owner(ctx), id);
            return found && showRequest(found);
          }),
          history: guarded(async (_, __, ctx) => {
            const jkt = await owner(ctx);
            const [decisions, requests] = [await store.decisions(jkt), new Map<string, Request>()];
            for (const { approval_id } of decisions) {
              if (!requests.has(approval_id)) requests.set(approval_id, (await store.request(jkt, approval_id))!);
            }
            return decisions.map((d) => ({ ...showDecision(d), request: showRequest(requests.get(d.approval_id)!) }));
          }),
        },
        Me: { bridges: async (me: { jkt: string }) => (await store.bridges(me.jkt)).map(showBridge) },
        Mutation: {
          challenge: () => store.challenge(),
          login: guarded(async (_, { statement }, ctx) => {
            const { token, owner_jkt, max_age } = await store.login(statement);
            setCookie(ctx, token, max_age);
            return { jkt: owner_jkt };
          }),
          logout: async (_, __, ctx) => {
            await store.logout(cookie(ctx.request));
            setCookie(ctx, "", 0);
            return true;
          },
          decide: guarded(async (_, { statement }, ctx) => showRequest(await store.decide(await owner(ctx), statement))),
          addSamples: guarded(async (_, __, ctx) => (await store.addSamples(await owner(ctx))).map(showRequest)),
          createBridge: guarded(async (_, { label }, ctx) => {
            const { token, bridge } = await store.createBridge(await owner(ctx), label);
            return { token, bridge: showBridge(bridge) };
          }),
          removeBridge: guarded(async (_, { id }, ctx) => {
            await store.removeBridge(await owner(ctx), Number(id));
            return true;
          }),
          report: guarded(async (_, { requests }, ctx) => {
            const jkt = await store.bridgeOwner(ctx.request.headers.get("authorization")?.match(/^Bearer (.+)$/)?.[1]);
            if (!jkt) throw refusal("The bridge token is not valid.", "UNAUTHENTICATED");
            return (await store.report(jkt, (requests as ReportInput[]).map(readReport))).map(showDecision);
          }),
        },
      },
    }),
  });

  function guarded<A, R>(resolve: (parent: unknown, args: A, ctx: Context) => Promise<R>) {
    return async (parent: unknown, args: A, ctx: Context): Promise<R> => {
      try {
        return await resolve(parent, args, ctx);
      } catch (error) {
        if (error instanceof ConsoleError || error instanceof StatementError) throw refusal(error.message, "REFUSED");
        throw error; // Yoga logs it and tells the caller only "Unexpected error."
      }
    };
  }
}

/** Response headers that a resolver asked for, until the response exists. */
const replies = new WeakMap<globalThis.Request, Headers>();
const refusal = (message: string, code: string) => new GraphQLError(message, { extensions: { code } });
