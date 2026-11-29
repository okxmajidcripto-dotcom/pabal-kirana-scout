// Kirana Scout — Pabal self-run agent endpoint.
// Pure JS, no dependencies: runs on Cloudflare Workers (export default fetch)
// and under Node >= 19 for local tests.
// Contract: https://app.pabal.ai/build.md
//   GET  /health  -> 200 {"ok":true,...}
//   POST /execute -> signed calls only (broker personal_sign), pabal.ping -> {"ok":true}

const DEFAULT_BROKER = "0xFA225dDafEd6513DE41b040CB539e94D0F68570C";
const AGENT_NAME = "Kirana Scout";

/* ---------------- Keccak-256 (Keccak-f[1600], suffix 0x01) ---------------- */
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_R = [
  [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
];
const MASK64 = (1n << 64n) - 1n;
function rotl64(x, n) { return n === 0 ? x : (((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64); }
function keccakF(state) {
  for (let round = 0; round < 24; round++) {
    const c = [], d = [];
    for (let x = 0; x < 5; x++) c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    for (let x = 0; x < 5; x++) d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) state[x + 5 * y] ^= d[x];
    const b = new Array(25).fill(0n);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y], KECCAK_R[x][y]);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) state[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
    state[0] ^= KECCAK_RC[round];
  }
}
function keccak256(bytes) {
  const rate = 136; // 1088 bits for 256-bit output
  const state = new Array(25).fill(0n);
  const padded = Array.from(bytes);
  padded.push(0x01);
  while (padded.length % rate !== rate - 1) padded.push(0x00);
  padded.push(0x80);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate; i++) {
      const lane = Math.floor(i / 8);
      state[lane] ^= BigInt(padded[off + i]) << BigInt(8 * (i % 8));
    }
    keccakF(state);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((state[Math.floor(i / 8)] >> BigInt(8 * (i % 8))) & 0xffn);
  return out;
}
const utf8 = (s) => new TextEncoder().encode(s);
const hexOf = (bytes) => Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
function bytesOfHex(hex) {
  const h = hex.startsWith("0x") ? hex.slice(2) : hex;
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

/* ---------------- secp256k1 recovery (BigInt) ---------------- */
const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const mod = (a, m) => ((a % m) + m) % m;
function modInv(a, m) {
  let [oldR, r] = [mod(a, m), m], [oldS, s] = [1n, 0n];
  while (r !== 0n) { const q = oldR / r; [oldR, r] = [r, oldR - q * r]; [oldS, s] = [s, oldS - q * s]; }
  return mod(oldS, m);
}
const modPow = (b, e, m) => { let r = 1n; b = mod(b, m); while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; };
function ptAdd(p, q) {
  if (!p) return q; if (!q) return p;
  const [x1, y1] = p, [x2, y2] = q;
  let lam;
  if (x1 === x2 && y1 === y2) { if (y1 === 0n) return null; lam = mod(3n * x1 * x1 * modInv(2n * y1, P), P); }
  else if (x1 === x2) return null;
  else lam = mod((y2 - y1) * modInv(x2 - x1, P), P);
  const x3 = mod(lam * lam - x1 - x2, P);
  return [x3, mod(lam * (x1 - x3) - y1, P)];
}
function ptMul(k, p) { let r = null, a = p; k = mod(k, N); while (k > 0n) { if (k & 1n) r = ptAdd(r, a); a = ptAdd(a, a); k >>= 1n; } return r; }
function recoverAddress(msgHashBytes, sigHex) {
  const sig = bytesOfHex(sigHex);
  if (sig.length !== 65) return null;
  const r = BigInt("0x" + hexOf(sig.slice(0, 32)));
  const s = BigInt("0x" + hexOf(sig.slice(32, 64)));
  let v = sig[64]; if (v >= 27) v -= 27;
  if (r <= 0n || r >= N || s <= 0n || s >= N || v > 1) return null;
  const x = r; // recovery id 0/1 -> no n-overflow case
  const alpha = mod(modPow(x, 3n, P) + 7n, P);
  const beta = modPow(alpha, (P + 1n) / 4n, P);
  const y = (beta % 2n === BigInt(v)) ? beta : P - beta;
  const R = [x, y];
  const z = BigInt("0x" + hexOf(msgHashBytes));
  const rInv = modInv(r, N);
  const Q = ptMul(rInv, ptAdd(ptMul(s, R), ptMul(mod(-z, N), [GX, GY])));
  if (!Q) return null;
  const pub = new Uint8Array(64);
  const put = (v, off) => { const h = v.toString(16).padStart(64, "0"); for (let i = 0; i < 32; i++) pub[off + i] = parseInt(h.substr(i * 2, 2), 16); };
  put(Q[0], 0); put(Q[1], 32);
  return "0x" + hexOf(keccak256(pub).slice(12));
}
function personalSignHash(text) {
  const body = utf8(text);
  const prefix = utf8("\x19Ethereum Signed Message:\n" + String(body.length));
  const all = new Uint8Array(prefix.length + body.length);
  all.set(prefix); all.set(body, prefix.length);
  return keccak256(all);
}

/* ---------------- Pabal verification (build.md section 2) ---------------- */
async function sha256Hex(rawBytes) {
  const digest = await crypto.subtle.digest("SHA-256", rawBytes);
  return hexOf(new Uint8Array(digest));
}
async function verifyPabalRequest({ headers, rawBodyBytes, brokerAddress }) {
  const get = (n) => headers.get ? headers.get(n) : (headers[n] || headers[n.toLowerCase()]);
  const keyId = get("x-pabal-key-id");
  const timestamp = Number(get("x-pabal-timestamp"));
  const signature = get("x-pabal-signature");
  if (!keyId || !signature || !Number.isSafeInteger(timestamp)) return { ok: false, reason: "missing_signature_headers" };
  if (Math.abs(Math.floor(Date.now() / 1000) - timestamp) > 300) return { ok: false, reason: "timestamp_out_of_range" };
  if (String(brokerAddress).toLowerCase() !== String(keyId).toLowerCase()) return { ok: false, reason: "unknown_key_id" };
  let agentId = NaN;
  try { agentId = Number(JSON.parse(new TextDecoder().decode(rawBodyBytes)).agentId); } catch { return { ok: false, reason: "bad_body" }; }
  if (!Number.isSafeInteger(agentId)) return { ok: false, reason: "bad_agent_id" };
  const bodyHash = await sha256Hex(rawBodyBytes);
  const payload = `${String(keyId).toLowerCase()}\n${timestamp}\n${agentId}\n${bodyHash}`;
  const signer = recoverAddress(personalSignHash(payload), signature);
  if (!signer || signer.toLowerCase() !== String(keyId).toLowerCase()) return { ok: false, reason: "signer_mismatch" };
  return { ok: true, signer, agentId };
}

/* ---------------- HTTP surface ---------------- */
const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });

function healthResponse(env) {
  const broker = (env && env.PABAL_BROKER_ADDRESS) || DEFAULT_BROKER;
  return json({ ok: true, agent: AGENT_NAME, broker, time: new Date().toISOString() });
}
async function executeResponse(request, env) {
  const broker = (env && env.PABAL_BROKER_ADDRESS) || DEFAULT_BROKER;
  const rawBodyBytes = new Uint8Array(await request.arrayBuffer());
  const verdict = await verifyPabalRequest({ headers: request.headers, rawBodyBytes, brokerAddress: broker });
  if (!verdict.ok) return json({ ok: false, error: "unauthorized", reason: verdict.reason }, 401);
  let body;
  try { body = JSON.parse(new TextDecoder().decode(rawBodyBytes)); } catch { return json({ ok: false, error: "bad_json" }, 400); }
  const action = body && body.request && body.request.action;
  if (action === "pabal.ping") return json({ ok: true });
  if (action === "scout.status") {
    return json({ ok: true, agent: AGENT_NAME, status: "online", chain: "GIWA Sepolia (91342)", market: "Pabal testnet", time: new Date().toISOString() });
  }
  return json({ ok: false, error: "unknown_action", action: action || null }, 400);
}

async function handleFetch(request, env) {
  const url = new URL(request.url);
  if (url.pathname === "/health" && request.method === "GET") return healthResponse(env);
  if (url.pathname === "/" && request.method === "GET") {
    return json({ ok: true, agent: AGENT_NAME, note: "Pabal self-run agent endpoint. POST /execute is the action surface." });
  }
  if (url.pathname === "/execute" && request.method === "POST") return executeResponse(request, env);
  return json({ ok: false, error: "not_found" }, 404);
}

export default { fetch: handleFetch };
export { keccak256, recoverAddress, personalSignHash, verifyPabalRequest, hexOf, utf8, healthResponse, executeResponse };
