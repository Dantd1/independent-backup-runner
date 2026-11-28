import { nativeProfileApproved } from "./native-profile.mjs";
// Preparation contract only. Never import this policy into the active staging runner.
const reject = (ok, code) => {
  if (!ok) throw Object.assign(Error(code), { safeCode: code });
};
const fields = [
  "projectRef",
  "cfAccount",
  "kvNamespace",
  "r2Bucket",
  "b2BucketId",
  "b2Name",
  "repository",
  "recipientReference",
];
const isCount = (n) => Number.isSafeInteger(n) && n >= 0;
export function productionSitesOrigin(production) {
  const value = production?.sitesOrigin ?? "https://xfindersites.fun";
  let url;
  try {
    url = new URL(value);
  } catch {
    reject(false, "sites_origin_rejected");
  }
  reject(
    url.protocol === "https:" && !url.username && !url.password &&
      !url.port && url.pathname === "/" && !url.search && !url.hash &&
      /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(url.hostname),
    "sites_origin_rejected",
  );
  return url.origin;
}
export function assertMetadataOnly(value) {
  if (!value || typeof value !== "object") return;
  for (const [key, child] of Object.entries(value)) {
    reject(
      !/^(secret|password|token|apiKey|applicationKey|privateKey|privateJwk|accessToken|refreshToken|serviceRoleKey|connectionString|databaseUrl|keyMaterial)$/i
        .test(key),
      "credential_values_not_supported",
    );
    assertMetadataOnly(child);
  }
}
export function productionContract(anchors) {
  assertMetadataOnly(anchors);
  reject(
    anchors?.production?.environment === "production" &&
      anchors?.staging?.environment === "staging",
    "environment_anchor_required",
  );
  const { production: p, staging: s } = anchors;
  productionSitesOrigin(p);
  reject(
    fields.every((k) =>
      typeof p[k] === "string" && p[k].length > 0 && typeof s[k] === "string" &&
      s[k].length > 0
    ),
    "complete_anchor_required",
  );
  // Cloudflare account can be shared; all environment-specific resources must differ.
  reject(
    fields.filter((k) => k !== "cfAccount").every((k) => p[k] !== s[k]),
    "cross_environment_anchor_collision",
  );
  reject(
    /^[a-z0-9]{20}$/.test(p.projectRef) && /^[a-f0-9]{32}$/.test(p.cfAccount) &&
      /^[a-f0-9]{32}$/.test(p.kvNamespace),
    "invalid_source_anchor",
  );
  reject(
    /^[a-z0-9-]+-production$/.test(p.r2Bucket) && p.prefix === "production/" &&
      s.prefix === "staging/",
    "invalid_destination_prefix",
  );
  reject(
    /^[a-z0-9-]+production[a-z0-9-]*$/.test(p.b2Name) &&
      /^[a-z0-9]+$/.test(p.b2BucketId),
    "invalid_destination_anchor",
  );
  reject(
    /^[a-z0-9-]+\/[a-z0-9-]+$/i.test(p.repository),
    "invalid_executor_anchor",
  );
  return Object.freeze({
    production: Object.freeze({ ...p }),
    staging: Object.freeze({ ...s }),
    mode: "preparation-only",
  });
}

export function validateBindings(contract, observed) {
  assertMetadataOnly(observed);
  reject(
    contract?.mode === "preparation-only",
    "preparation_contract_required",
  );
  const p = contract.production;
  reject(
    observed?.environment === "production" &&
      fields.every((k) => observed[k] === p[k]) && observed.prefix === p.prefix,
    "production_binding_mismatch",
  );
  for (const source of ["database", "storage", "sites"]) {
    const c = observed.credentials?.[source];
    reject(
      c?.environment === "production" &&
        c.resource === (source === "sites" ? p.r2Bucket : p.projectRef) &&
        c.readOnly === true && typeof c.issuerId === "string" &&
        c.issuerId.length > 0,
      "source_reader_scope_mismatch",
    );
    reject(
      !Object.values(observed.stagingCredentialIds || {}).includes(c.issuerId),
      "staging_credential_reused",
    );
  }
  const r = observed.credentials?.destinationReader,
    w = observed.credentials?.destinationWriter;
  reject(
    r?.environment === "production" && w?.environment === "production" &&
      r.bucketId === p.b2BucketId && w.bucketId === p.b2BucketId &&
      r.prefix === p.prefix && w.prefix === p.prefix &&
      r.issuerId !== w.issuerId,
    "destination_reader_writer_scope_mismatch",
  );
  reject(
    r.read === true && r.write === false && w.write === true &&
      w.read === false && w.delete === false,
    "destination_capabilities_excessive",
  );
  reject(
    [r.issuerId, w.issuerId].every((id) =>
      typeof id === "string" && id.length > 0 &&
      !Object.values(observed.stagingCredentialIds || {}).includes(id)
    ),
    "staging_destination_credential_reused",
  );
  const db = observed.databaseRights;
  reject(
    db?.transactionReadOnly === true && db.applicationWriteGrants === 0 &&
      (db.unsafeDefiners === 0 ||
        nativeProfileApproved({
          anchors: contract,
          nativeCapabilityReview: observed.nativeCapabilityReview,
        })),
    "database_application_write_scope_rejected",
  );
  reject(
    db.nativePublicCapabilities === 0 ||
      observed.nativePublicCapabilitiesExplicitlyApproved === true,
    "native_public_capabilities_not_approved",
  );
  reject(
    observed.dispatchRepository === p.repository &&
      observed.dispatchRepository !== contract.staging.repository,
    "staging_dispatch_boundary_rejected",
  );
  reject(
    observed.recipientRecoveryVerified === true,
    "production_recipient_recovery_unverified",
  );
  return true;
}

export function temporaryPaidBudgetValid(q, now = Date.now()) {
  const b = q?.temporaryPaidBudget;
  if (!b || !Number.isFinite(now)) return false;
  const day = new Date(now).toISOString().slice(0, 10);
  const expires = Date.parse(b.expiresAt);
  const dayEnd = Date.parse(day + "T00:00:00Z") + 86400000;
  return b.approved === true && b.quotaDayUTC === day &&
    Number.isFinite(expires) && expires > now && expires <= dayEnd &&
    typeof b.reference === "string" && b.reference.length > 0 &&
    isCount(b.authorizedAdditionalBytes) && b.authorizedAdditionalBytes > 0 &&
    b.authorizedAdditionalBytes <= 5000000000 &&
    isCount(b.remainingAdditionalBytes) &&
    b.remainingAdditionalBytes <= b.authorizedAdditionalBytes &&
    isCount(q.downloadRemainingBytes) &&
    q.downloadRemainingBytes <= b.remainingAdditionalBytes &&
    Number.isFinite(b.maxCostUSD) && b.maxCostUSD > 0 && b.maxCostUSD <= 1 &&
    Number.isFinite(b.costUsedUpperUSD) && b.costUsedUpperUSD >= 0 &&
    b.costUsedUpperUSD + b.remainingAdditionalBytes / 1000000000 * 0.01 <=
      b.maxCostUSD &&
    q?.b2?.storageCapUSD === 0 &&
    Number.isFinite(q.b2.downloadCapUSD) && q.b2.downloadCapUSD > 0 &&
    q.b2.downloadCapUSD <= b.maxCostUSD;
}

export function recurringMonthlyBudgetValid(q, now = Date.now()) {
  const grant = q?.recurringMonthlyBudget,
    expires = Date.parse(grant?.expiresAt);
  return Number.isFinite(now) && grant?.issuer === "shared-backup-ledger-v1" &&
    grant.monthUTC === new Date(now).toISOString().slice(0, 7) &&
    /^[a-z0-9-]{1,100}$/.test(grant.operationId || "") && expires > now &&
    expires - now <= 25 * 60000 &&
    Number.isSafeInteger(grant.authorizedDownloadBytes) &&
    grant.authorizedDownloadBytes > 0 &&
    Number.isSafeInteger(grant.projectedUpperMicroUSD) &&
    grant.projectedUpperMicroUSD >= 0 &&
    grant.projectedUpperMicroUSD <= 4500000 &&
    Number.isSafeInteger(q.downloadRemainingBytes) &&
    q.downloadRemainingBytes <= grant.authorizedDownloadBytes &&
    q.b2?.storageCapUSD === 0 && Number.isFinite(q.b2.downloadCapUSD) &&
    q.b2.downloadCapUSD >= 0 && q.b2.downloadCapUSD <= 0.1;
}

export function capacityDecision(q, now = Date.now()) {
  const reasons = [];
  const fresh = (x) =>
    x?.verified === true && Number.isFinite(Date.parse(x.observedAt)) &&
    now - Date.parse(x.observedAt) >= 0 &&
    now - Date.parse(x.observedAt) <= 1800000;
  if (!fresh(q?.b2)) reasons.push("b2_allowance_not_current");
  if (!fresh(q?.supabase)) reasons.push("supabase_egress_not_current");
  if (!fresh(q?.cloudflare)) {
    reasons.push("cloudflare_read_allowance_not_current");
  }
  if (!fresh(q?.github)) reasons.push("github_runner_policy_not_current");
  const amounts = [
    "storedBytes",
    "newCiphertextBytes",
    "retentionGrowthBytes",
    "plannedRestoreBytes",
    "plannedReadbackBytes",
    "downloadRemainingBytes",
    "captureReadBytes",
    "supabaseEgressRemainingBytes",
  ];
  if (!amounts.every((k) => isCount(q?.[k]))) {
    reasons.push("measured_capacity_required");
  }
  const paidBudget = temporaryPaidBudgetValid(q, now) ||
    recurringMonthlyBudgetValid(q, now);
  if (
    (q?.b2?.storageCapUSD !== 0 || q?.b2?.downloadCapUSD !== 0) && !paidBudget
  ) {
    reasons.push("zero_spend_caps_required");
  }
  for (const kind of ["classB", "classC"]) {
    const remaining = q?.b2?.remaining?.[kind],
      planned = q?.b2?.planned?.[kind];
    if (
      !isCount(remaining) || remaining > 2500 || !isCount(planned) ||
      planned > remaining
    ) {
      reasons.push("b2_" + kind + "_daily_headroom_required");
    }
  }
  if (
    q?.github?.visibility !== "public" ||
    q?.github?.runner !== "ubuntu-24.04" || q?.github?.artifacts !== false ||
    q?.github?.cache !== false
  ) reasons.push("unapproved_compute_or_storage_cost");
  if (amounts.every((k) => isCount(q?.[k]))) {
    if (
      q.storedBytes + q.newCiphertextBytes + q.retentionGrowthBytes > 9000000000
    ) reasons.push("retention_exceeds_capacity_guard");
    if (
      q.plannedRestoreBytes + q.plannedReadbackBytes > q.downloadRemainingBytes
    ) {
      reasons.push("restore_requires_another_free_window");
    }
    if (q.captureReadBytes > q.supabaseEgressRemainingBytes) {
      reasons.push("capture_exceeds_included_egress");
    }
  }
  for (
    const kind of [
      "r2ClassA",
      "r2ClassB",
      "kvReads",
      "kvLists",
      "workerRequests",
      "workerCpuMs",
    ]
  ) {
    const remaining = q?.cloudflare?.remaining?.[kind],
      planned = q?.cloudflare?.planned?.[kind];
    if (!isCount(remaining) || !isCount(planned) || planned > remaining) {
      reasons.push("cloudflare_" + kind + "_headroom_required");
    }
  }
  return {
    allowed: reasons.length === 0,
    reasons,
    storageGuardBytes: 9000000000,
    paidUsageAuthorized: paidBudget,
  };
}

export function authorizePreparation(command) {
  reject(
    ["preflight", "simulate"].includes(command),
    "production_activation_not_available_in_candidate",
  );
  return {
    liveCaptureEnabled: false,
    productionDeploymentApproved: false,
    scheduleEnabled: false,
    newCredentialsAllowed: false,
  };
}

export function preflightCandidate(
  input,
  now = Date.now(),
) {
  assertMetadataOnly(input);
  const { anchors, observed, quota } = input;
  authorizePreparation("preflight");
  const blocked = [];
  let contract;
  try {
    contract = productionContract(anchors);
  } catch (e) {
    blocked.push(e.safeCode);
  }
  if (contract) {
    try {
      validateBindings(contract, observed);
    } catch (e) {
      blocked.push(e.safeCode);
    }
  }
  const capacity = capacityDecision(quota, now);
  blocked.push(...capacity.reasons);
  return {
    status: blocked.length
      ? "blocked_pending_verification"
      : "preparation_contract_verified",
    blocked,
    capacity,
    liveCaptureEnabled: false,
    productionDeploymentApproved: false,
    productionCoverageVerified: false,
    fullServiceRpoRtoCertified: false,
  };
}
