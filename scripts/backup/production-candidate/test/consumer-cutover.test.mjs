import test from "node:test";
import assert from "node:assert/strict";
import { reconcileMonthlyAdmission } from "../monthly-admission.mjs";
import {
  readMonthlyBackupBudget,
  reserveMonthlyBackupBudget,
} from "../monthly-budget.mjs";
import { createSharedConsumptionAuthority } from "../shared-consumption.mjs";
import { createBackupCoordinator } from "../coordinator-state.mjs";
import {
  consumerOperationId,
  prepareLedgerConsumer,
  stagingConsumerLimits,
} from "../consumer-cutover.mjs";
import { withLedgerB2Consumer } from "../ledger-consumer.mjs";

function fixture() {
  const data = new Map();
  let tail = Promise.resolve(), at = Date.parse("2026-11-28T19:00:00Z");
  const storage = {
    get: (k) => structuredClone(data.get(k)),
    transaction(fn) {
      const next = tail.then(async () => {
        const staged = new Map(structuredClone([...data]));
        const value = await fn({
          get: (k) => structuredClone(staged.get(k)),
          put: (k, v) => staged.set(k, structuredClone(v)),
        });
        data.clear();
        for (const [k, v] of staged) data.set(k, v);
        return value;
      });
      tail = next.catch(() => {});
      return next;
    },
  };
  const now = () => at,
    source = { source: "account_ledger", monthUTC: "2026-11" };
  const opening = {
    requestId: "reviewed-opening",
    monthUTC: "2026-11",
    providerObservedAtUTC: new Date(at).toISOString(),
    validUntilUTC: "2026-12-01T00:00:00Z",
    reportedMonthSpendUpperMicroUSD: 1000000,
    coverageRevision: "a".repeat(40),
    coveredParticipants: [
      "staging",
      "production",
      "monitor",
      "vault",
      "recovery",
    ],
  };
  const authority = createSharedConsumptionAuthority(storage, {
    accountReference: "synthetic",
    now,
    requireMonthlyAdmission: true,
  });
  return {
    data,
    storage,
    now,
    source,
    opening,
    authority,
    advance: (ms) => {
      at += ms;
    },
    open: () => reconcileMonthlyAdmission(storage, opening, at),
  };
}
test("reconciliation retains existing reservations and separately dates invoice and live ledger snapshots", async () => {
  const f = fixture();
  await reserveMonthlyBackupBudget(f.storage, {
    requestId: "before-cutover",
    participant: "recovery",
    forecastMicroUSD: 500,
    monthUTC: "2026-11",
    observedAtUTC: f.opening.providerObservedAtUTC,
    reportedMonthSpendUpperMicroUSD: 500000,
  }, f.now());
  await f.open();
  assert.equal((await f.open()).applied, false);
  f.advance(12 * 3600000);
  const r = await reserveMonthlyBackupBudget(
    f.storage,
    {
      ...f.source,
      requestId: "next-auto",
      participant: "staging",
      forecastMicroUSD: 1000,
    },
    f.now(),
    { requireAdmission: true },
  );
  assert.equal(r.execute, true);
  const view = await readMonthlyBackupBudget(f.storage, f.now());
  assert.equal(view.reservedMicroUSD, 1500);
  assert.equal(
    view.admission.providerObservedAtUTC,
    f.opening.providerObservedAtUTC,
  );
  assert.notEqual(view.snapshotAtUTC, view.admission.providerObservedAtUTC);
  await assert.rejects(f.open(), /monthly_reconciliation_review_required/);
});
test("missing month, stale opening, incomplete coverage and fake refreshed billing fail closed", async () => {
  const f = fixture();
  const reserve = () =>
    reserveMonthlyBackupBudget(
      f.storage,
      {
        ...f.source,
        requestId: "one",
        participant: "staging",
        forecastMicroUSD: 10,
      },
      f.now(),
      { requireAdmission: true },
    );
  assert.equal((await reserve()).status, "monthly_admission_required");
  await assert.rejects(
    reconcileMonthlyAdmission(f.storage, {
      ...f.opening,
      coveredParticipants: ["staging"],
    }, f.now()),
  );
  await assert.rejects(
    reconcileMonthlyAdmission(f.storage, {
      ...f.opening,
      providerObservedAtUTC: "2026-11-27T00:00:00Z",
    }, f.now()),
  );
  await f.open();
  await assert.rejects(
    reserveMonthlyBackupBudget(
      f.storage,
      {
        requestId: "forged",
        participant: "staging",
        forecastMicroUSD: 1,
        monthUTC: "2026-11",
        observedAtUTC: new Date(f.now()).toISOString(),
        reportedMonthSpendUpperMicroUSD: 0,
      },
      f.now(),
      { requireAdmission: true },
    ),
  );
  f.advance(3 * 86400000);
  assert.equal(
    (await reserveMonthlyBackupBudget(
      f.storage,
      {
        ...f.source,
        monthUTC: "2026-12",
        requestId: "december",
        participant: "recovery",
        forecastMicroUSD: 1,
      },
      f.now(),
      { requireAdmission: true },
    )).status,
    "monthly_admission_required",
  );
  assert.equal(f.data.has("monthly-backup-budget/2026-12"), false);
});
test("production, shared consumers and monitor enforce the same strict monthly basis", async () => {
  const f = fixture();
  await f.open();
  const coordinator = createBackupCoordinator(f.storage, {
    projectRef: "p".repeat(20),
    repository: "example/production",
    now: f.now,
    requireMonthlyAdmission: true,
  });
  const claimed = await coordinator.claim({
    operationId: "gha-123-1-capture",
    projectRef: "p".repeat(20),
    repository: "example/production",
    leaseMs: 60000,
    maxDestinationBytes: 1024,
    maxUploadBytes: 1024,
    maxSourceRequests: 1,
    budget: f.source,
  });
  assert(claimed.execute);
  const monitor = await coordinator.reserveMonitor({ requestId: "monitor" });
  assert(monitor.execute);
  const results = await Promise.all(
    ["vault", "recovery"].map((participant) =>
      f.authority.reserve({
        participant,
        accountReference: "synthetic",
        operationId: participant,
        maxRequests: 1,
        maxDownloadBytes: 1,
        maxUploadBytes: 0,
        leaseMs: 60000,
        otherCostUpperMicroUSD: 2300000,
        budget: f.source,
      })
    ),
  );
  assert.equal(results.filter((r) => r.execute).length, 1);
  assert(
    (await coordinator.monitorState()).budget.projectedUpperMicroUSD > 3300000,
  );
});
test("runner IDs are stable per step and attempt, unknown contexts and fixed foreign IDs are rejected", async () => {
  const f = fixture();
  await f.open();
  const binding = {
    participant: "staging",
    accountReference: "synthetic",
    repository: "example/staging",
    limits: stagingConsumerLimits,
  };
  const env = {
    GITHUB_REPOSITORY: "example/staging",
    GITHUB_REF: "refs/heads/automation",
    GITHUB_EVENT_NAME: "workflow_dispatch",
    GITHUB_RUN_ID: "1234",
    GITHUB_RUN_ATTEMPT: "2",
  };
  const prepare = (operation) =>
    prepareLedgerConsumer("staging", binding, {
      authority: f.authority,
      operation,
      env,
    });
  const check = await prepare("schedule-check"),
    copy = await prepare("backup-packed");
  assert.equal(check.operationId, "gha-1234-2-schedule-check");
  assert.notEqual(copy.operationId, check.operationId);
  assert.equal((await f.authority.reserve(check)).execute, true);
  assert.equal(
    (await f.authority.reserve(await prepare("schedule-check"))).execute,
    false,
  );
  await assert.rejects(
    prepareLedgerConsumer("staging", binding, {
      authority: f.authority,
      operation: "schedule-check",
      env: { ...env, GITHUB_REF: "refs/pull/1/merge" },
    }),
  );
  assert.throws(() =>
    consumerOperationId("vault", "vault-write", binding, {}, undefined)
  );
  assert.equal(copy.budget.observedAtUTC, undefined);
  assert.equal(copy.budget.source, "account_ledger");
});
test("vault and recovery entry adapters close grants, retain reservations on failure and never fall back", async () => {
  for (const participant of ["vault", "recovery"]) {
    const f = fixture();
    await f.open();
    const operation = participant === "vault"
      ? "vault-write"
      : "remote-recovery";
    const binding = {
      participant,
      accountReference: "synthetic",
      limits: {
        [operation]: {
          maxRequests: 2,
          maxDownloadBytes: 1024,
          maxUploadBytes: 32,
          otherCostUpperMicroUSD: 0,
        },
      },
    };
    const env = {
      SHARED_BUDGET_REQUIRED: "true",
      SHARED_BUDGET_MODE: "ledger",
      SHARED_BUDGET_URL: "https://coordinator.invalid",
      SHARED_BUDGET_KEY: "synthetic-only-key-for-local-tests",
      SHARED_BUDGET_BINDING: JSON.stringify(binding),
    };
    let bodies = 0;
    const fetcher = async (url, o) => {
      if (new URL(url).hostname === "coordinator.invalid") {
        const method = new URL(url).pathname.split("/").at(-1),
          input = JSON.parse(o.body);
        const fn = {
          status: "status",
          reserve: "reserve",
          assert: "assertLive",
          close: "close",
        }[method];
        return Response.json(await f.authority[fn](input));
      }
      bodies++;
      return new Response("encrypted-fixture");
    };
    await assert.rejects(
      withLedgerB2Consumer(participant, {
        env,
        operation,
        operationId: "approved-window",
        fetcher,
        now: f.now,
        work: async ({ fetchImpl }) => {
          await fetchImpl("https://api005.backblazeb2.com/synthetic", {
            method: "POST",
            body: "encrypted",
          });
          throw Error("controlled_failure");
        },
      }),
      /controlled_failure/,
    );
    assert.equal(bodies, 1);
    assert(
      f.data.get(
        "shared-consumer/" + participant + "-approved-window-" + operation,
      ).closed,
    );
    assert(f.data.get("monthly-backup-budget/2026-11").reservedMicroUSD > 0);
  }
});
