// Vercel Edge Function for GET /health (rewritten from /health in vercel.json).
import { healthResponse } from "../worker.js";

export const config = { runtime: "edge" };

export default function handler() {
  return healthResponse({});
}
