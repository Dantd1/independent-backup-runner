import { requireSafe as check } from "./http.mjs";

const modes = new Set([
  "capture",
  "schedule-check",
  "backup",
  "backup-packed",
  "inventory",
  "database-probe",
  "configuration-backup",
  "configuration-destination-probe",
  "vault-write",
  "remote-recovery",
]);

export function consumerOperationId(
  participant,
  operation,
  binding,
  env,
  operatorId,
) {
  check(modes.has(operation), "consumer_operation_not_reviewed");
  if (["staging", "production"].includes(participant)) {
    check(
      env.GITHUB_REPOSITORY === binding.repository &&
        env.GITHUB_REF === "refs/heads/automation" &&
        ["schedule", "workflow_dispatch"].includes(env.GITHUB_EVENT_NAME) &&
        /^\d{1,20}$/.test(env.GITHUB_RUN_ID ?? "") &&
        /^\d{1,4}$/.test(env.GITHUB_RUN_ATTEMPT ?? ""),
      "consumer_trusted_runner_identity_required",
    );
    return `gha-${env.GITHUB_RUN_ID}-${env.GITHUB_RUN_ATTEMPT}-${operation}`;
  }
  check(
    ["vault", "recovery"].includes(participant) &&
      /^[a-z0-9-]{8,70}$/.test(operatorId ?? ""),
    "consumer_operator_id_required",
  );
  return `${participant}-${operatorId}-${operation}`;
}

export async function prepareLedgerConsumer(participant, binding, {
  authority,
  operation,
  env = {},
  operationId,
} = {}) {
  const limits = binding?.limits?.[operation];
  check(
    binding?.participant === participant &&
      typeof binding.accountReference === "string" && limits &&
      Number.isSafeInteger(limits.maxRequests) && limits.maxRequests > 0 &&
      limits.maxRequests <= 100000 &&
      Number.isSafeInteger(limits.maxDownloadBytes) &&
      limits.maxDownloadBytes > 0 &&
      Number.isSafeInteger(limits.maxUploadBytes) &&
      limits.maxUploadBytes >= 0 &&
      Number.isSafeInteger(limits.otherCostUpperMicroUSD) &&
      limits.otherCostUpperMicroUSD >= 0,
    "consumer_reviewed_limits_required",
  );
  const id = consumerOperationId(
    participant,
    operation,
    binding,
    env,
    operationId,
  );
  check(id.length <= 100, "consumer_operation_id_limit");
  const status = await authority.status({
    participant,
    accountReference: binding.accountReference,
  });
  check(
    status?.admission?.ready === true &&
      /^\d{4}-\d{2}$/.test(status.month ?? "") &&
      status.status === "account_budget_observed",
    "consumer_monthly_admission_required",
  );
  return {
    operationId: id,
    participant,
    accountReference: binding.accountReference,
    ...limits,
    leaseMs: 25 * 60000,
    // Snapshot time is not a refreshed invoice. Only the server resolves this basis.
    budget: { source: "account_ledger", monthUTC: status.month },
  };
}

// Generic reviewed ceilings; real binding/targets stay in the protected environment.
export const stagingConsumerLimits = Object.freeze({
  "schedule-check": {
    maxRequests: 8,
    maxDownloadBytes: 262144,
    maxUploadBytes: 0,
    otherCostUpperMicroUSD: 0,
  },
  "backup": {
    maxRequests: 7200,
    maxDownloadBytes: 80 * 1048576,
    maxUploadBytes: 130 * 1048576,
    otherCostUpperMicroUSD: 100,
  },
  "backup-packed": {
    maxRequests: 7200,
    maxDownloadBytes: 80 * 1048576,
    maxUploadBytes: 130 * 1048576,
    otherCostUpperMicroUSD: 100,
  },
  "inventory": {
    maxRequests: 256,
    maxDownloadBytes: 64 * 1048576,
    maxUploadBytes: 1048576,
    otherCostUpperMicroUSD: 0,
  },
  "database-probe": {
    maxRequests: 16,
    maxDownloadBytes: 1048576,
    maxUploadBytes: 1048576,
    otherCostUpperMicroUSD: 0,
  },
  "configuration-backup": {
    maxRequests: 256,
    maxDownloadBytes: 64 * 1048576,
    maxUploadBytes: 16 * 1048576,
    otherCostUpperMicroUSD: 100,
  },
  "configuration-destination-probe": {
    maxRequests: 256,
    maxDownloadBytes: 64 * 1048576,
    maxUploadBytes: 1048576,
    otherCostUpperMicroUSD: 0,
  },
});
