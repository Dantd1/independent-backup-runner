// Review candidate only. A durable, shared transactional adapter is mandatory;
// runner-local files and independent per-environment ledgers are insufficient.
import { requireSafe as check } from "./http.mjs";
import { readMonthlyAdmission } from "./monthly-admission.mjs";

export const MONTHLY_BACKUP_BUDGET = Object.freeze({
  authorizedMicroUSD: 5000000,
  stopMicroUSD: 4500000,
  alertMicroUSD: 3750000,
});
const amount = (value) => Number.isSafeInteger(value) && value >= 0;

// Conservatively charge every byte; do not depend on a free egress allowance.
export function downloadCostUpperMicroUSD(bytes) {
  check(amount(bytes), "monthly_budget_forecast_invalid");
  return Math.ceil(bytes / 100000);
}

// Internal conservative reserve, not a provider price: USD0.10 per uploaded GB.
// Covers the candidate's <=62-day retention; existing storage belongs in billing.
export function uploadStorageReserveMicroUSD(bytes) {
  check(amount(bytes), "monthly_budget_upload_invalid");
  return Math.ceil(bytes / 10000);
}

// Read the account ledger, not just the last production operation's receipt.
export async function readMonthlyBackupBudget(storage, now = Date.now()) {
  const month = new Date(now).toISOString().slice(0, 7);
  const state = await storage.get("monthly-backup-budget/" + month);
  if (!state) {
    return { month, status: "budget_not_observed", earlyAlertRequired: true };
  }
  check(
    state.version === 2 && state.month === month &&
      amount(state.observedSpendUpperMicroUSD) &&
      amount(state.reservedMicroUSD),
    "monthly_budget_reconciliation_required",
  );
  const projected = state.observedSpendUpperMicroUSD + state.reservedMicroUSD;
  check(amount(projected), "monthly_budget_overflow");
  return {
    month,
    snapshotAtUTC: new Date(now).toISOString(),
    admission: await readMonthlyAdmission(storage, now),
    status: projected >= MONTHLY_BACKUP_BUDGET.stopMicroUSD
      ? "blocked_before_ceiling"
      : "account_budget_observed",
    projectedUpperMicroUSD: projected,
    reservedMicroUSD: state.reservedMicroUSD,
    observedSpendUpperMicroUSD: state.observedSpendUpperMicroUSD,
    earlyAlertRequired: projected >= MONTHLY_BACKUP_BUDGET.alertMicroUSD,
    remainingBeforeStopMicroUSD: Math.max(
      0,
      MONTHLY_BACKUP_BUDGET.stopMicroUSD - projected,
    ),
  };
}

export async function reserveMonthlyBackupBudget(
  storage,
  request,
  now = Date.now(),
  { requireAdmission = false } = {},
) {
  const observed = Date.parse(request?.observedAtUTC);
  const fromLedger = request?.source === "account_ledger";
  check(
    Number.isFinite(now) &&
      (fromLedger
        ? request.observedAtUTC === undefined &&
          request.reportedMonthSpendUpperMicroUSD === undefined
        : !requireAdmission && Number.isFinite(observed) && observed <= now &&
          now - observed <= 1800000) &&
      typeof storage?.transaction === "function" &&
      /^[a-z0-9-]{1,100}$/.test(request?.requestId || "") &&
      ["staging", "production", "monitor", "vault", "recovery"].includes(
        request?.participant,
      ) &&
      amount(request.forecastMicroUSD) &&
      (fromLedger || amount(request.reportedMonthSpendUpperMicroUSD)),
    "monthly_budget_current_shared_input_required",
  );
  const month = new Date(now).toISOString().slice(0, 7);
  check(request.monthUTC === month, "monthly_budget_month_mismatch");
  return storage.transaction(async (tx) => {
    if (fromLedger && !(await readMonthlyAdmission(tx, now)).ready) {
      return {
        execute: false,
        status: "monthly_admission_required",
        month,
        earlyAlertRequired: true,
      };
    }
    const key = "monthly-backup-budget/" + month;
    const state = await tx.get(key) ??
      {
        version: 2,
        month,
        observedSpendUpperMicroUSD: 0,
        reservedMicroUSD: 0,
        reservationCount: 0,
      };
    check(
      state.version === 2 && state.month === month &&
        amount(state.observedSpendUpperMicroUSD) &&
        amount(state.reservedMicroUSD) && amount(state.reservationCount) &&
        state.reservationCount < 10000,
      "monthly_budget_reconciliation_required",
    );
    const receiptKey = key + "/request/" + request.requestId;
    const prior = await tx.get(receiptKey);
    const observedUpper = Math.max(
      state.observedSpendUpperMicroUSD,
      fromLedger
        ? state.observedSpendUpperMicroUSD
        : request.reportedMonthSpendUpperMicroUSD,
    );
    state.observedSpendUpperMicroUSD = observedUpper;
    if (prior) {
      check(
        prior.microUSD === request.forecastMicroUSD &&
          prior.participant === request.participant,
        "monthly_budget_request_conflict",
      );
      await tx.put(key, state);
      return { execute: false, status: "already_reserved", month };
    }
    // Retain reservations after errors/crashes. Observed billing never decreases
    // the upper bound, and no free quota is minted by a date or participant change.
    const projected = observedUpper + state.reservedMicroUSD +
      request.forecastMicroUSD;
    check(amount(projected), "monthly_budget_overflow");
    state.observedSpendUpperMicroUSD = observedUpper;
    if (projected > MONTHLY_BACKUP_BUDGET.stopMicroUSD) {
      // Persist a higher billing observation even when refusing the operation.
      // A subsequent lower report must not reopen the available budget.
      await tx.put(key, state);
      return {
        execute: false,
        status: "blocked_before_ceiling",
        month,
        projectedUpperMicroUSD: projected,
        earlyAlertRequired: true,
      };
    }
    state.reservedMicroUSD += request.forecastMicroUSD;
    state.reservationCount++;
    await tx.put(receiptKey, {
      requestId: request.requestId,
      participant: request.participant,
      microUSD: request.forecastMicroUSD,
      at: new Date(now).toISOString(),
    });
    await tx.put(key, state);
    return {
      execute: true,
      status: "reserved",
      month,
      projectedUpperMicroUSD: projected,
      earlyAlertRequired: projected >= MONTHLY_BACKUP_BUDGET.alertMicroUSD,
      remainingBeforeStopMicroUSD: MONTHLY_BACKUP_BUDGET.stopMicroUSD -
        projected,
    };
  });
}
