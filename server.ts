import { Database } from "bun:sqlite";
import { createHmac, randomUUID } from "node:crypto";

const SECRET = "dummy-lab-secret-2026";
const db = new Database(":memory:");

db.run(`
  CREATE TABLE invoices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid TEXT UNIQUE NOT NULL,
    owner_id TEXT NOT NULL,
    item TEXT NOT NULL,
    amount INTEGER NOT NULL
  )
`);

// Seed 20 data dummy sintetis: 1-10 milik user_a, 11-20 milik user_b
const insert = db.prepare("INSERT INTO invoices (uuid, owner_id, item, amount) VALUES (?, ?, ?, ?)");
for (let i = 1; i <= 10; i++) insert.run(randomUUID(), "user_a", `Invoice A-${i}`, i * 10000);
for (let i = 1; i <= 10; i++) insert.run(randomUUID(), "user_b", `Invoice B-${i}`, i * 25000);

// Helper JWT HS256 sederhana (standar RFC 7519)
const b64u = (s: string) => Buffer.from(s).toString("base64url");
function signJwt(payload: { sub: string; role: string }) {
  const header = b64u(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64u(JSON.stringify(payload));
  const sig = createHmac("sha256", SECRET).update(`${header}.${body}`).digest("base64url");
  return `${header}.${body}.${sig}`;
}
function verifyJwt(req: Request): { sub: string; role: string } | null {
  const token = req.headers.get("authorization")?.replace("Bearer ", "");
  if (!token) return null;
  const [h, b, s] = token.split(".");
  if (!h || !b || !s) return null;
  const expected = createHmac("sha256", SECRET).update(`${h}.${b}`).digest("base64url");
  if (s !== expected) return null;
  return JSON.parse(Buffer.from(b, "base64url").toString());
}

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });

Bun.serve({
  port: 3000,
  async fetch(req) {
    const url = new URL(req.url);
    const path = url.pathname;

    // Login dummy untuk mendapatkan JWT
    if (req.method === "POST" && path === "/api/login") {
      const { userId } = (await req.json()) as { userId: string };
      return json({ token: signJwt({ sub: userId, role: "user" }) });
    }

    // Autentikasi wajib untuk semua endpoint /api/*
    const user = verifyJwt(req);
    if (!user) return json({ error: "Unauthorized" }, 401);

    // Endpoint sah milik sendiri (digunakan test script untuk simulasi UUID bocor)
    if (req.method === "GET" && path === "/api/my-invoices") {
      return json(db.query("SELECT * FROM invoices WHERE owner_id = ?").all(user.sub));
    }

    const match = path.match(/^\/api\/(v1|v2|v3a|v3b)\/invoices\/([^/]+)$/);
    if (!match) return json({ error: "Not Found" }, 404);
    const [, version, key] = match;

    // V1: Baseline (Sequential ID + JWT, tanpa cek owner_id)
    if (version === "v1") {
      const row = db.query("SELECT * FROM invoices WHERE id = ?").get(Number(key));
      if (!row) return json({ error: "Not Found" }, 404);
      if (req.method === "PATCH") {
        db.run("UPDATE invoices SET amount = 999 WHERE id = ?", [Number(key)]);
        return json({ updated: true, id: Number(key) });
      }
      return json(row);
    }

    // V2: Obscurity (UUIDv4 + JWT, tanpa cek owner_id)
    if (version === "v2") {
      const row = db.query("SELECT * FROM invoices WHERE uuid = ?").get(key);
      if (!row) return json({ error: "Not Found" }, 404);
      if (req.method === "PATCH") {
        db.run("UPDATE invoices SET amount = 999 WHERE uuid = ?", [key]);
        return json({ updated: true, uuid: key });
      }
      return json(row);
    }

    // V3a: Ownership Check dengan respons 403 Forbidden
    if (version === "v3a") {
      const row = db.query("SELECT * FROM invoices WHERE uuid = ?").get(key) as any;
      if (!row) return json({ error: "Not Found" }, 404);
      if (row.owner_id !== user.sub) return json({ error: "Forbidden" }, 403);
      if (req.method === "PATCH") {
        db.run("UPDATE invoices SET amount = 999 WHERE uuid = ?", [key]);
        return json({ updated: true, uuid: key });
      }
      return json(row);
    }

    // V3b: Scoped Ownership Check dengan respons seragam 404 Not Found
    if (version === "v3b") {
      const row = db
        .query("SELECT * FROM invoices WHERE uuid = ? AND owner_id = ?")
        .get(key, user.sub);
      if (!row) return json({ error: "Not Found" }, 404);
      if (req.method === "PATCH") {
        db.run("UPDATE invoices SET amount = 999 WHERE uuid = ? AND owner_id = ?", [key, user.sub]);
        return json({ updated: true, uuid: key });
      }
      return json(row);
    }

    return json({ error: "Method Not Allowed" }, 405);
  },
});

console.log("REST API Testbed berjalan di http://127.0.0.1:3000 (isolated localhost)");
