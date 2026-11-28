import { randomUUID } from "node:crypto";
import { Buffer } from "node:buffer";
import process from "node:process";
import { runProductionOperation } from "./operational.mjs";
import { createB2HealthPublisherDestination } from "./b2.mjs";
import { productionContract, validateBindings } from "./policy.mjs";
import { requireSafe as check } from "./http.mjs";

export function createHealthPublisher(
  config,
  { env = process.env, fetcher = fetch, now = Date.now } = {},
) {
  return async (health) => {
    const p = productionContract(config.anchors).production;
    check(
      health.environment === "production" &&
        health.projectRef === p.projectRef && health.exportersClosed === true,
      "health_publication_scope_rejected",
    );
    const reader = Buffer.from(env.PRODUCTION_B2_READER || ""),
      writer = Buffer.from(env.PRODUCTION_B2_WRITER || "");
    let destination, bytes, readback;
    try {
      destination = createB2HealthPublisherDestination(config, {
        keys: { Reader: reader, Writer: writer },
        fetcher,
        now,
        maxRequests: 32,
        maxBytes: 2 * 1024 * 1024,
        maxUploadBytes: 65536,
        timeoutMs: 15000,
      });
      bytes = Buffer.from(JSON.stringify(health));
      check(bytes.length <= 65536, "health_publication_size_rejected");
      const until = now() + 30 * 86400000,
        ref = await destination.putHealth(health, until);
      await destination.verifyRetentionVersion(ref, until);
      readback = await destination.getVersion(ref, 65536);
      check(readback.equals(bytes), "health_readback_failed");
      return ref;
    } finally {
      reader.fill(0);
      writer.fill(0);
      bytes?.fill(0);
      readback?.fill(0);
      destination?.close();
    }
  };
}

// Explicit invocation only. This module installs no trigger and opens no manual gate.
export async function runRecurringProductionCapture(
  config,
  {
    execution,
    coordinator,
    operationId,
    env,
    now = Date.now,
    runtimeFactory,
    publishHealth = createHealthPublisher(config, { env, now }),
  } = {},
) {
  const contract = productionContract(config.anchors);
  check(
    env?.SHARED_BUDGET_MODE !== "ledger" ||
      /^gha-\d{1,20}-\d{1,4}-capture$/.test(operationId ?? ""),
    "production_stable_operation_id_required",
  );
  operationId ??= randomUUID();
  validateBindings(contract, config.observed);
  check(
    execution?.limits && coordinator?.call &&
      typeof publishHealth === "function",
    "recurring_dependencies_required",
  );
  let at = now();
  const maxDestinationBytes = execution.limits.maxDestinationBytes;
  const claim = await coordinator.call("/claim", {
    operationId,
    projectRef: contract.production.projectRef,
    repository: contract.production.repository,
    leaseMs: 25 * 60000,
    maxDestinationBytes,
    maxUploadBytes: execution.limits.maxUploadBytes,
    maxSourceRequests: execution.limits.sourceLimits.maxRequests,
    budget: env?.SHARED_BUDGET_MODE === "ledger"
      ? {
        source: "account_ledger",
        monthUTC: new Date(at).toISOString().slice(0, 7),
      }
      : {
        monthUTC: new Date(at).toISOString().slice(0, 7),
        observedAtUTC: config.quota.b2.observedAt,
        reportedMonthSpendUpperMicroUSD:
          execution.reportedMonthSpendUpperMicroUSD,
      },
  });
  if (!claim.execute) {
    return {
      status: claim.status,
      capturePerformed: false,
      scheduleEnabled: false,
    };
  }
  at = now();
  try {
    const lease = {
      operationId,
      assertLive: async () => {
        const result = await coordinator.call("/assert", { operationId });
        check(result.live === true, "recurring_authority_live_proof_required");
        return result;
      },
    };
    const input = structuredClone(config);
    input.quota.downloadRemainingBytes = Math.min(
      input.quota.downloadRemainingBytes,
      maxDestinationBytes,
    );
    delete input.quota.temporaryPaidBudget;
    input.quota.recurringMonthlyBudget = {
      issuer: "shared-backup-ledger-v1",
      operationId,
      monthUTC: new Date(at).toISOString().slice(0, 7),
      expiresAt: new Date(claim.expiresAt).toISOString(),
      authorizedDownloadBytes: maxDestinationBytes,
      projectedUpperMicroUSD: claim.budget.projectedUpperMicroUSD,
    };
    const result = await runProductionOperation("capture", input, {
      env,
      now: at,
      runtimeFactory,
      recurringLease: lease,
      execution: {
        ...execution,
        approval: {
          approved: true,
          environment: "production",
          projectRef: contract.production.projectRef,
          repository: contract.production.repository,
          operation: "capture",
          expiresAt: new Date(claim.expiresAt).toISOString(),
        },
      },
    });
    check(
      result.status === "production_archive_captured" &&
        result.encryptedReceiptRef && result.essentialData?.tables > 0 &&
        result.essentialData.files > 0,
      "recurring_complete_capture_required",
    );
    await lease.assertLive();
    const closure = await coordinator.call("/close", { operationId });
    check(
      closure.exportersClosed === true,
      "recurring_source_closure_required",
    );
    const health = {
      format: "xfinder-production-backup-health-v1",
      environment: "production",
      projectRef: contract.production.projectRef,
      operationId,
      complete: true,
      exportersClosed: true,
      completedAt: new Date(now()).toISOString(),
      ...result.essentialData,
      fullServiceRpoRtoCertified: false,
    };
    const healthRef = await publishHealth(health);
    const completed = await coordinator.call("/complete", {
      operationId,
      health,
      healthRef,
    });
    return {
      ...result,
      ...completed,
      healthRef,
      operationId,
      scheduleEnabled: false,
    };
  } catch (error) {
    try {
      await coordinator.call("/fail", {
        operationId,
        reason: /^[a-z_]{1,80}$/.test(error.safeCode || "")
          ? error.safeCode
          : "capture_failed",
      });
    } catch {
      throw Object.assign(Error("recurring_closure_confirmation_pending"), {
        safeCode: "recurring_closure_confirmation_pending",
      });
    }
    throw error;
  }
}
