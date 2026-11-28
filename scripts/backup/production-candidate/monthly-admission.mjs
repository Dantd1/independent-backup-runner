import { requireSafe as check } from "./http.mjs";

const amount = (n) => Number.isSafeInteger(n) && n >= 0;
const participants = ["monitor", "production", "recovery", "staging", "vault"];

export async function readMonthlyAdmission(storage, at = Date.now()) {
  const month = new Date(at).toISOString().slice(0, 7);
  const record = await storage.get("monthly-backup-admission/" + month);
  const ready = record?.month === month && record.version === 1 &&
    Date.parse(record.validUntilUTC) > at;
  return {
    ready,
    status: ready ? "monthly_admission_open" : "monthly_admission_required",
    providerObservedAtUTC: record?.providerObservedAtUTC,
    reconciledAtUTC: record?.reconciledAtUTC,
    validUntilUTC: record?.validUntilUTC,
    coverageRevision: record?.coverageRevision,
  };
}

// Recovery-role operator action, not a self-reported runner invoice. Opening a
// month records provenance once; subsequent reservations keep accumulating.
export async function reconcileMonthlyAdmission(
  storage,
  input,
  at = Date.now(),
) {
  const observed = Date.parse(input?.providerObservedAtUTC);
  const until = Date.parse(input?.validUntilUTC);
  const date = new Date(at), month = date.toISOString().slice(0, 7);
  const monthEnd = Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 1);
  check(
    input?.monthUTC === month && Number.isFinite(observed) &&
      observed <= at && at - observed <= 1800000 && until > at &&
      until <= monthEnd &&
      amount(input.reportedMonthSpendUpperMicroUSD) &&
      /^[a-z0-9-]{1,100}$/.test(input.requestId ?? "") &&
      /^[a-f0-9]{40}$/.test(input.coverageRevision ?? "") &&
      Array.isArray(input.coveredParticipants) &&
      [...input.coveredParticipants].sort().join(",") ===
        participants.join(","),
    "monthly_reconciliation_review_required",
  );
  return storage.transaction(async (tx) => {
    const key = "monthly-backup-budget/" + month;
    const receiptKey = "monthly-backup-admission/" + month + "/" +
      input.requestId;
    const prior = await tx.get(receiptKey);
    if (prior) {
      check(
        JSON.stringify(prior) === JSON.stringify(input),
        "monthly_reconciliation_conflict",
      );
      return {
        status: "monthly_reconciliation_already_recorded",
        applied: false,
      };
    }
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
        amount(state.reservedMicroUSD) &&
        amount(state.reservationCount),
      "monthly_budget_reconciliation_required",
    );
    state.observedSpendUpperMicroUSD = Math.max(
      state.observedSpendUpperMicroUSD,
      input.reportedMonthSpendUpperMicroUSD,
    );
    await tx.put(key, state);
    await tx.put(receiptKey, input);
    await tx.put("monthly-backup-admission/" + month, {
      version: 1,
      month,
      providerObservedAtUTC: input.providerObservedAtUTC,
      reconciledAtUTC: new Date(at).toISOString(),
      validUntilUTC: input.validUntilUTC,
      coverageRevision: input.coverageRevision,
    });
    return {
      status: "monthly_reconciliation_recorded",
      applied: true,
      observedSpendUpperMicroUSD: state.observedSpendUpperMicroUSD,
      reservedMicroUSD: state.reservedMicroUSD,
    };
  });
}
