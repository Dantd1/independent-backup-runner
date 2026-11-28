import { assertMetadataOnly } from "./policy.mjs";
import { requireSafe as check } from "./http.mjs";
import { STAGING_REHEARSAL as s } from "./staging-rehearsal.mjs";

export function stagingArchiveTarget(value) {
  assertMetadataOnly(value);
  const p = Object.freeze(structuredClone(value));
  check(
    p?.environment === "staging" && p.projectRef === s.projectRef &&
      p.cfAccount === s.accountId && p.r2Bucket === s.r2Bucket &&
      p.kvNamespace === s.kvNamespace &&
      p.b2Name === "xfinder-backup-staging-20261120" &&
      p.b2BucketId === "06ceb12620a1fa94a11f0e15" &&
      /^staging\/candidate-integrated-v1\/[a-f0-9-]{36}\/$/.test(
        p.prefix || "",
      ),
    "staging_archive_target_rejected",
  );
  return p;
}
