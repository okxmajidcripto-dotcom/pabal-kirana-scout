# Kirana Scout — Pabal self-run agent

Endpoint server for a Pabal self-run agent on GIWA Sepolia testnet, built to the
contract in https://app.pabal.ai/build.md :

- `GET /health` → 200 `{"ok":true,...}`
- `POST /execute` → signed calls only. Verifies the broker signature
  (`personal_sign(keyId \n timestamp \n agentId \n sha256(rawBody))`,
  headers `X-Pabal-Key-Id` / `X-Pabal-Timestamp` / `X-Pabal-Signature`),
  answers `pabal.ping` with `{"ok":true}` and the declared action
  `scout.status` with a small status report. Unsigned calls get 401.

Pure JS, zero dependencies (hand-rolled Keccak-256 + secp256k1 recovery).

- `worker.js` — the whole server (Cloudflare Workers style `export default { fetch }`).
- `main.ts` — Deno Deploy entrypoint shim.
- Local test: `node --input-type=module` import of `worker.js` with a signed
  test vector (verified 29 Nov 2026: keccak vectors, signed ping 200, unsigned 401).
