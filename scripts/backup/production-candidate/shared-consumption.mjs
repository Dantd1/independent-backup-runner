import { boundedHttp, requireSafe as check } from "./http.mjs";
import {
  downloadCostUpperMicroUSD,
  readMonthlyBackupBudget,
  reserveMonthlyBackupBudget,
  uploadStorageReserveMicroUSD,
} from "./monthly-budget.mjs";

const participants = new Set(["staging", "vault", "recovery"]);
const id = (v) => typeof v === "string" && /^[a-z0-9-]{1,100}$/.test(v);
const positive = (v) => Number.isSafeInteger(v) && v > 0;

// Install behind an authenticated service, using the SAME account storage as production.
// No endpoint, credential or schedule is installed by this module.
export function createSharedConsumptionAuthority(
  storage,
  { accountReference, now = Date.now } = {},
) {
  check(
    id(accountReference) && typeof storage?.transaction === "function",
    "shared_authority_binding_required",
  );
  return {
    async status({ participant, accountReference: account }) {
      check(
        account === accountReference && participants.has(participant),
        "shared_consumer_binding_rejected",
      );
      return await readMonthlyBackupBudget(storage, now());
    },
    async reserve(request) {
      const at = now();
      check(
        request.accountReference === accountReference &&
          participants.has(request.participant) && id(request.operationId) &&
          positive(request.maxDownloadBytes) && positive(request.maxRequests) &&
          request.maxRequests <= 100000 && positive(request.leaseMs) &&
          request.leaseMs <= 25 * 60000 &&
          (request.maxUploadBytes === undefined ||
            Number.isSafeInteger(request.maxUploadBytes) &&
              request.maxUploadBytes >= 0) &&
          Number.isSafeInteger(request.otherCostUpperMicroUSD) &&
          request.otherCostUpperMicroUSD >= 0,
        "shared_consumption_request_rejected",
      );
      const forecastMicroUSD =
        downloadCostUpperMicroUSD(request.maxDownloadBytes) +
        uploadStorageReserveMicroUSD(request.maxUploadBytes ?? 0) +
        request.otherCostUpperMicroUSD;
      check(
        Number.isSafeInteger(forecastMicroUSD),
        "shared_consumption_forecast_rejected",
      );
      return storage.transaction(async (tx) => {
        const key = "shared-consumer/" + request.operationId;
        if (await tx.get(key)) {
          return {
            execute: false,
            status: "consumer_operation_already_claimed",
          };
        }
        const budget = await reserveMonthlyBackupBudget({
          transaction: (fn) => fn(tx),
        }, {
          ...request.budget,
          requestId: request.operationId,
          participant: request.participant,
          forecastMicroUSD,
        }, at);
        if (!budget.execute) return budget;
        const grant = {
          operationId: request.operationId,
          participant: request.participant,
          accountReference,
          // A November reservation cannot finance December requests.
          expiresAt: Math.min(
            at + request.leaseMs,
            Date.UTC(
              new Date(at).getUTCFullYear(),
              new Date(at).getUTCMonth() + 1,
              1,
            ),
          ),
          maxDownloadBytes: request.maxDownloadBytes,
          maxUploadBytes: request.maxUploadBytes ?? 0,
          maxRequests: request.maxRequests,
        };
        await tx.put(key, grant);
        return { ...budget, grant };
      });
    },
    async assertLive({ operationId, participant, accountReference: account }) {
      check(
        account === accountReference && id(operationId) &&
          participants.has(participant),
        "shared_consumer_binding_rejected",
      );
      const grant = await storage.get("shared-consumer/" + operationId);
      check(
        grant?.participant === participant &&
          grant.accountReference === account && grant.expiresAt > now() &&
          !grant.closed,
        "shared_consumer_closed_or_expired",
      );
      return { live: true };
    },
    async close({ operationId, participant, accountReference: account }) {
      check(
        account === accountReference && id(operationId) &&
          participants.has(participant),
        "shared_consumer_binding_rejected",
      );
      return storage.transaction(async (tx) => {
        const key = "shared-consumer/" + operationId, grant = await tx.get(key);
        check(
          grant?.participant === participant &&
            grant.accountReference === account,
          "shared_consumer_binding_rejected",
        );
        await tx.put(key, { ...grant, closed: true });
        return { closed: true };
      });
    },
  };
}

// Consumer adapters receive only the metered transport, never an unmetered fallback.
// Failure retains the whole reservation; reuse of an operation cannot reopen it.
export async function runSharedReadOperation(
  request,
  { authority, work, allowRequest, fetcher = fetch, now = Date.now } = {},
) {
  check(
    typeof authority?.reserve === "function" &&
      typeof authority.assertLive === "function" &&
      typeof authority.close === "function" && typeof work === "function" &&
      typeof allowRequest === "function",
    "shared_read_dependencies_required",
  );
  const result = await authority.reserve(request);
  if (!result.execute) return { status: result.status, executed: false };
  const grant = result.grant,
    binding = {
      operationId: request.operationId,
      participant: request.participant,
      accountReference: request.accountReference,
    };
  let http, timer;
  try {
    check(
      grant?.operationId === request.operationId &&
        grant.participant === request.participant &&
        grant.accountReference === request.accountReference &&
        grant.maxDownloadBytes === request.maxDownloadBytes &&
        grant.maxRequests === request.maxRequests &&
        Number.isFinite(grant.expiresAt) && grant.expiresAt > now() &&
        grant.expiresAt - now() <= 25 * 60000,
      "shared_live_grant_required",
    );
    http = boundedHttp({
      maxRequests: grant.maxRequests,
      maxBytes: grant.maxDownloadBytes,
      timeoutMs: Math.min(15000, grant.expiresAt - now()),
      fetcher: async (url, options) => {
        check(
          now() < grant.expiresAt && allowRequest(url, options) === true,
          "shared_read_policy_or_expiry_rejected",
        );
        check(
          (await authority.assertLive(binding)).live === true,
          "shared_live_authority_required",
        );
        return fetcher(url, options);
      },
    });
    timer = setTimeout(() => http.close(), grant.expiresAt - now());
    const value = await work({ request: http.request, usage: http.usage });
    check(
      (await authority.assertLive(binding)).live === true,
      "shared_live_authority_required",
    );
    return {
      status: "shared_read_completed",
      executed: true,
      usage: http.usage(),
      value,
    };
  } finally {
    clearTimeout(timer);
    http?.close();
    // No refund and no silent successful result if durable closure fails.
    check(
      (await authority.close(binding)).closed === true,
      "shared_closure_confirmation_pending",
    );
  }
}
