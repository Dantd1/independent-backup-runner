import { withSharedBudgetEntry } from "./shared-budget-entry.mjs";
import { runSharedB2Operation } from "./shared-b2-operation.mjs";
import { requireSafe as check } from "./http.mjs";

// Adapter for existing vault/recovery programs with an injected fetchImpl.
// A download from cache/local disk needs no network reservation at all.
export function withLedgerB2Consumer(participant, {
  env,
  operation,
  operationId,
  work,
  fetcher = fetch,
  now = Date.now,
} = {}) {
  check(
    ["vault", "recovery"].includes(participant) &&
      env?.SHARED_BUDGET_MODE === "ledger",
    "ledger_operator_binding_required",
  );
  return withSharedBudgetEntry(participant, {
    env,
    operation,
    operationId,
    fetcher,
    now,
    work: ({ authority, request }) =>
      runSharedB2Operation(request, {
        authority,
        now,
        fetcher,
        allowRequest: () => true,
        work: ({ fetcher, assertLive }) =>
          work({ fetchImpl: fetcher, assertLive }),
      }),
  });
}
