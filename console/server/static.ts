// Serves the built page from memory. Only files that existed at the start have a path, so no path can leave the folder.
import { readdir, readFile } from "node:fs/promises";
import type { IncomingMessage, ServerResponse } from "node:http";
import { extname, join, relative } from "node:path";

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
};

// This page signs payments: no code or style from elsewhere, no inline code, no frame around it.
const HEADERS = {
  "content-security-policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'",
  "cross-origin-opener-policy": "same-origin",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
};

export async function openPage(folder: string) {
  const files = new Map<string, { type: string; body: Buffer }>();
  for (const entry of await readdir(folder, { recursive: true, withFileTypes: true }).catch(() => [])) {
    const type = TYPES[extname(entry.name)];
    if (!entry.isFile() || !type) continue;
    const path = join(entry.parentPath, entry.name);
    files.set(`/${relative(folder, path).replaceAll("\\", "/")}`, { type, body: await readFile(path) });
  }
  if (!files.size) console.warn("The page is not built, so only /graphql answers. Run: pnpm build");

  return (path: string, request: IncomingMessage, response: ServerResponse) => {
    const file = files.get(path === "/" ? "/index.html" : path);
    if (!file) return void response.writeHead(404, HEADERS).end();
    if (request.method !== "GET" && request.method !== "HEAD") return void response.writeHead(405, HEADERS).end();
    const cache = path.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache";
    response.writeHead(200, { ...HEADERS, "content-type": file.type, "content-length": file.body.length, "cache-control": cache });
    response.end(request.method === "HEAD" ? undefined : file.body);
  };
}
