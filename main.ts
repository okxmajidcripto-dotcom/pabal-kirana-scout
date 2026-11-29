// Deno Deploy entrypoint — thin shim over the portable worker.js.
import worker from "./worker.js";

Deno.serve((req: Request) =>
  worker.fetch(req, {
    PABAL_BROKER_ADDRESS: Deno.env.get("PABAL_BROKER_ADDRESS") ?? undefined,
  })
);
