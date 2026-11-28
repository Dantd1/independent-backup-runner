import { Buffer } from "node:buffer";
import process from "node:process";
import { createSharedAuthorityClient } from "./shared-authority-client.mjs";
import { requireSafe as check } from "./http.mjs";

// No values in receipts. The HMAC is an existing, separately installed role key;
// this adapter never issues one or falls back to legacy access.
export async function withSharedBudgetEntry(participant, {
  env = process.env,
  work,
  fetcher = fetch,
  now = Date.now,
} = {}) {
  check(
    ["staging", "vault", "recovery"].includes(participant) &&
      env.SHARED_BUDGET_REQUIRED === "true" && typeof work === "function",
    "shared_budget_entry_required",
  );
  let client;
  const key = Buffer.from(env.SHARED_BUDGET_KEY || "");
  try {
    const input = JSON.parse(env.SHARED_BUDGET_INPUT || "null");
    check(
      input?.participant === participant &&
        typeof input.accountReference === "string",
      "shared_budget_entry_binding_rejected",
    );
    client = createSharedAuthorityClient({
      participant,
      accountReference: input.accountReference,
      url: env.SHARED_BUDGET_URL,
      key,
      fetcher,
      now,
    });
    key.fill(0);
    return await work({ authority: client, request: input });
  } finally {
    key.fill(0);
    client?.dispose();
  }
}
