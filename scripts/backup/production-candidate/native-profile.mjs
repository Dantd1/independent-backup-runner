const check = (ok, code) => {
  if (!ok) throw Object.assign(Error(code), { safeCode: code });
};

const canonical = (items) =>
  JSON.stringify(items.map((item) => JSON.stringify(item)).sort());
export function nativeProfileApproved(config) {
  const p = config.observed?.nativeCapabilityReview ??
    config.nativeCapabilityReview;
  return p?.approved === true && p.environment === "production" &&
    p.globalReadIncludesVaultAcknowledged === true &&
    p.projectRef === config.anchors?.production?.projectRef &&
    typeof p.approvalReference === "string" && p.approvalReference.length > 0 &&
    ["writeObjects", "callableDefiners", "nativeFunctions"].every((k) =>
      Array.isArray(p[k]) && p[k].length <= 100 &&
      p[k].every((v) => typeof v === "string" && v.length <= 2048)
    );
}
export function assertNativeProfile(config, audit) {
  if (
    audit.write_grants === 0 && audit.unsafe_definers === 0 &&
    !(audit.native_functions?.length) && audit.vault_read !== true
  ) return;
  check(
    nativeProfileApproved(config),
    "production_native_capability_review_required",
  );
  const p = config.observed?.nativeCapabilityReview ??
    config.nativeCapabilityReview;
  for (
    const [expected, actual] of [["writeObjects", "write_objects"], [
      "callableDefiners",
      "callable_definers",
    ], ["nativeFunctions", "native_functions"]]
  ) {
    check(
      Array.isArray(audit[actual]) &&
        canonical(p[expected]) === canonical(audit[actual]),
      "production_native_capability_drift",
    );
  }
  check(
    audit.write_grants === p.writeObjects.length &&
      audit.unsafe_definers === p.callableDefiners.length,
    "production_native_capability_counts_mismatch",
  );
  check(
    p.writeObjects.every((name) =>
      /^(net\.(?:_http_response|http_request_queue|http_request_queue_id_seq)|cron\.job_run_details):/
        .test(name)
    ),
    "production_application_write_grants_rejected",
  );
}
