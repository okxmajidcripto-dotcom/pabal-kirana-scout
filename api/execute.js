// Vercel Edge Function for POST /execute (rewritten from /execute in vercel.json).
import { executeResponse } from "../worker.js";

export const config = { runtime: "edge" };

export default function handler(request) {
  return executeResponse(request, {});
}
