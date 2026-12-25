// The page's side of the GraphQL API. test/web.test.ts checks every document here against the schema.
import { LOGIN_TYP } from "../shared/decision.ts";
import { type Signer, sign } from "../shared/jws.ts";

export interface Request {
  id: string;
  status: "PENDING" | "APPROVED" | "DENIED" | "EXPIRED" | "PAID";
  amountMinor: number;
  currency: string;
  payeeId: string;
  cartId: string;
  itemsHash: string;
  agentJkt: string;
  mandateId: string;
  payeeName: string;
  itemsJson: string;
  reasons: string[];
  expiresAt: number;
  sample: boolean;
}
export interface Decision {
  seq: number;
  requestId: string;
  verdict: "APPROVE" | "DENY";
  statement: string;
  decidedAt: number;
  request: Request;
}
export interface Bridge {
  id: string;
  label: string;
  createdAt: number;
  seenAt: number | null;
}

const REQUEST = "id status amountMinor currency payeeId cartId itemsHash agentJkt mandateId payeeName itemsJson reasons expiresAt sample";
export const documents = {
  me: "{ me { jkt } }",
  challenge: "mutation { challenge }",
  login: "mutation ($statement: String!) { login(statement: $statement) { jkt } }",
  logout: "mutation { logout }",
  requests: `{ requests { ${REQUEST} } }`,
  decide: "mutation ($statement: String!) { decide(statement: $statement) { id status } }",
  addSamples: "mutation { addSamples { id } }",
  history: `{ history { seq requestId verdict statement decidedAt request { ${REQUEST} } } }`,
  bridges: "{ me { bridges { id label createdAt seenAt } } }",
  createBridge: "mutation ($label: String!) { createBridge(label: $label) { token } }",
  removeBridge: "mutation ($id: ID!) { removeBridge(id: $id) }",
};

class ApiError extends Error {
  code: string | undefined;
  constructor(message: string, code?: string) {
    super(message);
    this.code = code;
  }
}

async function send(name: keyof typeof documents, variables: object = {}): Promise<any> {
  const response = await fetch("/graphql", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ query: documents[name], variables }),
  }).catch(() => {
    throw new ApiError("The console does not answer. Check your connection.");
  });
  const body = await response.json().catch(() => ({}));
  const [error] = body.errors ?? [];
  if (error) throw new ApiError(error.message, error.extensions?.code);
  if (!body.data) throw new ApiError(`The console answered with an error (${response.status}).`);
  return body.data;
}

/** Calls the API as this device. Signs in when there is no session, which needs nothing from the person. */
export function connect(signer: Signer) {
  let login: Promise<void> | undefined;
  const signIn = async () => {
    const { challenge } = await send("challenge");
    await send("login", { statement: await sign(signer, LOGIN_TYP, { iss: signer.jkt, aud: location.origin, nonce: challenge }) });
  };
  // A cookie of an earlier key would show that key's queue.
  const ready = async () => {
    if ((await send("me")).me?.jkt !== signer.jkt) await signIn();
  };
  return async (name: keyof typeof documents, variables?: object): Promise<any> => {
    login ??= ready().catch((error: unknown) => {
      login = undefined;
      throw error;
    });
    await login;
    try {
      return await send(name, variables);
    } catch (error) {
      if (!(error instanceof ApiError) || error.code !== "UNAUTHENTICATED") throw error;
      await signIn();
      return send(name, variables);
    }
  };
}
export type Call = ReturnType<typeof connect>;
