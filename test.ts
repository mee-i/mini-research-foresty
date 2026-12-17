import { randomUUID } from "node:crypto";

const BASE = "http://127.0.0.1:3000";

async function login(userId: string): Promise<string> {
  const res = await fetch(`${BASE}/api/login`, {
    method: "POST",
    body: JSON.stringify({ userId }),
  });
  return ((await res.json()) as { token: string }).token;
}

async function req(token: string, method: "GET" | "PATCH", path: string) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}` },
  });
  return res.status;
}

const tokenA = await login("user_a");
const tokenB = await login("user_b");

// Ambil daftar invoice asli milik user_b (untuk simulasi skenario ID bocor)
const userBInvoices = (await (
  await fetch(`${BASE}/api/my-invoices`, { headers: { Authorization: `Bearer ${tokenB}` } })
).json()) as Array<{ id: number; uuid: string }>;

const variants = [
  { name: "V1: Baseline (Seq ID)", prefix: "v1", useSeq: true },
  { name: "V2: Obscurity (UUIDv4)", prefix: "v2", useSeq: false },
  { name: "V3a: Ownership (403)", prefix: "v3a", useSeq: false },
  { name: "V3b: Scoped Query (404)", prefix: "v3b", useSeq: false },
];

const results = [];

for (const v of variants) {
  // Skenario A: Enumerasi Buta (10 tebakan ID oleh user_a)
  let enumBypass = 0;
  for (let i = 11; i <= 20; i++) {
    const guess = v.useSeq ? String(i) : randomUUID();
    if ((await req(tokenA, "GET", `/api/${v.prefix}/invoices/${guess}`)) === 200) enumBypass++;
  }

  // Skenario B: Kebocoran ID (10 GET + 10 PATCH pakai ID asli user_b)
  let leakBypass = 0;
  for (const inv of userBInvoices) {
    const target = v.useSeq ? String(inv.id) : inv.uuid;
    if ((await req(tokenA, "GET", `/api/${v.prefix}/invoices/${target}`)) === 200) leakBypass++;
    if ((await req(tokenA, "PATCH", `/api/${v.prefix}/invoices/${target}`)) === 200) leakBypass++;
  }

  // Skenario C: Cek Kebocoran Keberadaan ID (ID valid milik user_b vs ID palsu)
  const validTarget = v.useSeq ? String(userBInvoices[0].id) : userBInvoices[0].uuid;
  const fakeTarget = v.useSeq ? "9999" : randomUUID();
  const statusValid = await req(tokenA, "GET", `/api/${v.prefix}/invoices/${validTarget}`);
  const statusFake = await req(tokenA, "GET", `/api/${v.prefix}/invoices/${fakeTarget}`);

  results.push({
    Varian: v.name,
    "Bypass Enumerasi": `${(enumBypass / 10) * 100}%`,
    "Bypass ID Bocor": `${(leakBypass / 20) * 100}%`,
    "Status (Valid vs Palsu)": `${statusValid} vs ${statusFake}`,
    "Bocor Keberadaan ID": statusValid !== statusFake ? "YA" : "TIDAK",
  });
}

console.log("\nHASIL PENGUJIAN BOLA/IDOR (USER A -> RESOURCE USER B)");
console.table(results);
