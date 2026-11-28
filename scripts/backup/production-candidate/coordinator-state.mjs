// Public async wrappers preserve rejection semantics around storage transactions.
// deno-lint-ignore-file require-await
import { requireSafe as check } from "./http.mjs";
import {
  downloadCostUpperMicroUSD,
  readMonthlyBackupBudget,
  reserveMonthlyBackupBudget,
  uploadStorageReserveMicroUSD,
} from "./monthly-budget.mjs";
import { assessProductionBackupHealth } from "./recurring-readiness.mjs";
import { createMonitorOutbox } from "./monitor-outbox.mjs";
const id = (v) => typeof v === "string" && /^[a-z0-9-]{1,100}$/.test(v);
const count = (v) => Number.isSafeInteger(v) && v > 0;
export const MAX_LEASE_MS = 25 * 60000;

// One coordination atom per billing account, shared by every backup participant.
export function createBackupCoordinator(
  storage,
  {
    projectRef,
    repository,
    now = Date.now,
    requireInitialPoint = false,
    initialDatabaseCapturedAt,
    requireMonthlyAdmission = false,
  } = {},
) {
  check(
    /^[a-z]{20}$/.test(projectRef || "") && typeof repository === "string",
    "coordinator_binding_required",
  );
  const active = (operation, at) =>
    operation?.phase === "active" && operation.expiresAt > at;
  const binding = (request) =>
    check(
      request.projectRef === projectRef && request.repository === repository,
      "coordinator_source_binding_rejected",
    );
  return {
    ...createMonitorOutbox(storage, { now }),
    async claim(request) {
      binding(request);
      const at = now();
      check(
        id(request.operationId) && count(request.maxDestinationBytes) &&
          (request.maxUploadBytes === undefined ||
            Number.isSafeInteger(request.maxUploadBytes) &&
              request.maxUploadBytes >= 0) &&
          count(request.maxSourceRequests) &&
          count(request.leaseMs) && request.leaseMs <= MAX_LEASE_MS,
        "coordinator_lease_input_rejected",
      );
      return storage.transaction(async (tx) => {
        const previous = await tx.get("operation/" + request.operationId);
        if (previous) {
          return { execute: false, status: "operation_already_claimed" };
        }
        const current = await tx.get("active-operation");
        if (
          active(current, at) ||
          current?.phase === "closing" && current.expiresAt > at
        ) {
          return { execute: false, status: "another_transfer_active" };
        }
        if (
          current && current.expiresAt <= at &&
          ["active", "closing"].includes(current.phase)
        ) {
          await tx.put("operation/" + current.operationId, {
            ...current,
            phase: "failed",
            reason: "lease_expired",
          });
          await tx.put("last-attempt", {
            operationId: current.operationId,
            phase: "failed",
            reason: "lease_expired",
            at,
          });
        }
        const last = await tx.get("success-health");
        const baseline = Date.parse(initialDatabaseCapturedAt);
        if (requireInitialPoint && !last) {
          check(
            Number.isFinite(baseline) && baseline > 0 && baseline <= at,
            "previous_capture_point_required",
          );
        }
        const previousPoint = Math.max(
          last ? Date.parse(last.databaseCapturedAt) : 0,
          Number.isFinite(baseline) ? baseline : 0,
        );
        if (previousPoint > 0 && at - previousPoint < 12 * 3600000) {
          return { execute: false, status: "twelve_hour_interval_not_elapsed" };
        }
        const budget = await reserveMonthlyBackupBudget(
          {
            transaction: (fn) => fn(tx),
          },
          {
            ...request.budget,
            participant: "production",
            requestId: request.operationId,
            forecastMicroUSD: downloadCostUpperMicroUSD(
              request.maxDestinationBytes + 2 * 1024 * 1024,
            ) + uploadStorageReserveMicroUSD(request.maxUploadBytes ?? 0),
          },
          at,
          { requireAdmission: requireMonthlyAdmission },
        );
        if (!budget.execute) {
          await tx.put("budget-status", { ...budget, at });
          return budget;
        }
        const lease = {
          operationId: request.operationId,
          projectRef,
          repository,
          phase: "active",
          startedAt: at,
          expiresAt: Math.min(
            at + request.leaseMs,
            Date.UTC(
              new Date(at).getUTCFullYear(),
              new Date(at).getUTCMonth() + 1,
              1,
            ),
          ),
          maxDestinationBytes: request.maxDestinationBytes,
          maxSourceRequests: request.maxSourceRequests,
          sourceRequests: 0,
          budget,
        };
        await tx.put("operation/" + request.operationId, lease);
        await tx.put("active-operation", lease);
        await tx.put("last-attempt", {
          operationId: request.operationId,
          phase: "active",
          at,
          expiresAt: lease.expiresAt,
        });
        await tx.put("budget-status", { ...budget, at });
        return {
          execute: true,
          status: "lease_claimed",
          operationId: request.operationId,
          expiresAt: lease.expiresAt,
          budget,
          maxDestinationBytes: request.maxDestinationBytes,
        };
      });
    },
    async assertLive(operationId) {
      check(id(operationId), "coordinator_operation_id_required");
      const lease = await storage.get("active-operation");
      check(
        lease?.operationId === operationId && active(lease, now()),
        "backup_lease_closed_or_expired",
      );
      return { live: true, expiresAt: lease.expiresAt };
    },
    async authorizeSource({ operationId, kind, recheck = false }) {
      check(
        id(operationId) && ["storage", "sites"].includes(kind) &&
          typeof recheck === "boolean",
        "lease_source_rejected",
      );
      return storage.transaction(async (tx) => {
        const lease = await tx.get("active-operation");
        check(
          lease?.operationId === operationId && active(lease, now()) &&
            (recheck || lease.sourceRequests < lease.maxSourceRequests),
          "backup_lease_closed_expired_or_exhausted",
        );
        if (!recheck) lease.sourceRequests++;
        await tx.put("active-operation", lease);
        await tx.put("operation/" + operationId, lease);
        return { allowed: true, expiresAt: lease.expiresAt };
      });
    },
    async closeSources(operationId) {
      return storage.transaction(async (tx) => {
        const lease = await tx.get("active-operation");
        check(
          lease?.operationId === operationId && active(lease, now()),
          "backup_lease_closed_or_expired",
        );
        lease.phase = "closing";
        await tx.put("active-operation", lease);
        await tx.put("operation/" + operationId, lease);
        return { exportersClosed: true, expiresAt: lease.expiresAt };
      });
    },
    async complete({ operationId, health, healthRef }) {
      return storage.transaction(async (tx) => {
        const lease = await tx.get("active-operation");
        check(
          lease?.operationId === operationId && lease.phase === "closing" &&
            lease.expiresAt > now(),
          "backup_completion_lease_required",
        );
        assessProductionBackupHealth(health, now(), projectRef);
        check(
          health.operationId === operationId &&
            healthRef?.name === "production/health/success.json" &&
            typeof healthRef.fileId === "string" && healthRef.fileId.length > 0,
          "published_health_reference_required",
        );
        lease.phase = "complete";
        await tx.put("active-operation", lease);
        await tx.put("operation/" + operationId, lease);
        await tx.put("success-health", health);
        await tx.put("last-attempt", {
          operationId,
          phase: "complete",
          at: now(),
        });
        return {
          status: "recurring_capture_complete_sources_closed",
          exportersClosed: true,
        };
      });
    },
    async fail({ operationId, reason = "capture_failed" }) {
      check(
        id(operationId) && /^[a-z_]{1,80}$/.test(reason),
        "coordinator_failure_input_rejected",
      );
      return storage.transaction(async (tx) => {
        const lease = await tx.get("active-operation");
        check(
          lease?.operationId === operationId,
          "coordinator_failure_binding_rejected",
        );
        if (lease.phase !== "complete") {
          lease.phase = "failed";
          lease.reason = reason;
          await tx.put("active-operation", lease);
          await tx.put("operation/" + operationId, lease);
          await tx.put("last-attempt", {
            operationId,
            phase: "failed",
            reason,
            at: now(),
          });
        }
        return { exportersClosed: true };
      });
    },
    async monitorState() {
      const lease = await storage.get("active-operation");
      const accountBudget = await readMonthlyBackupBudget(storage, now());
      const lastDecision = await storage.get("budget-status");
      return {
        attempt: await storage.get("last-attempt"),
        budget: lastDecision?.month === accountBudget.month &&
            lastDecision.status === "blocked_before_ceiling"
          ? {
            ...accountBudget,
            status: "blocked_before_ceiling",
            earlyAlertRequired: true,
          }
          : accountBudget,
        leaseExpired: Boolean(
          lease && ["active", "closing"].includes(lease.phase) &&
            lease.expiresAt <= now(),
        ),
      };
    },
    reserveMonitor(request) {
      return reserveMonthlyBackupBudget(
        storage,
        {
          ...(requireMonthlyAdmission
            ? {
              requestId: request.requestId,
              source: "account_ledger",
              monthUTC: new Date(now()).toISOString().slice(0, 7),
            }
            : request),
          participant: "monitor",
          forecastMicroUSD: downloadCostUpperMicroUSD(131072),
        },
        now(),
        { requireAdmission: requireMonthlyAdmission },
      );
    },
  };
}
