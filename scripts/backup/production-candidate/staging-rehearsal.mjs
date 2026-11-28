import { createHmac } from "node:crypto";
import { boundedHttp, requireSafe as check } from "./http.mjs";
import { assertMetadataOnly } from "./policy.mjs";

// Explicit staging-only qualification; never remap staging into productionContract.
export const STAGING_REHEARSAL = Object.freeze({
  projectRef: "qlwmpfdvctjutstrfloo",
  accountId: "251e823769fb08170ddc30eacefa2b6c",
  r2Bucket: "xfinder-sites-staging",
  kvNamespace: "a9b18e99073848d0b3c79bc60ab0cfe0",
  worker: "xfinder-backup-export-staging",
  storageEndpoint:
    "https://qlwmpfdvctjutstrfloo.supabase.co/functions/v1/staging-backup-export",
  sitesEndpoint:
    "https://xfinder-backup-export-staging.daniel-251.workers.dev/",
});

export async function inspectStagingReaders(
  { keys, fetcher, now = Date.now } = {},
) {
  const http = boundedHttp({
    fetcher,
    maxRequests: 2,
    maxBytes: 32768,
    timeoutMs: 15000,
  });
  const results = [], secrets = [];
  try {
    for (const kind of ["storage", "sites"]) {
      const key = keys?.[kind];
      check(
        typeof key?.keyId === "string" && key.keyId.length > 0 &&
          Buffer.isBuffer(key.secret) && key.secret.length >= 32,
        "rehearsal_protected_reader_required",
      );
    }
    for (const kind of ["storage", "sites"]) {
      const key = keys[kind], secret = Buffer.from(key.secret);
      secrets.push(secret);
      const body = JSON.stringify({ operation: "metadata" }),
        timestamp = String(now());
      const r = await http.request(STAGING_REHEARSAL[kind + "Endpoint"], {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-backup-key-id": key.keyId,
          "x-backup-time": timestamp,
          "x-backup-signature": createHmac("sha256", secret).update(
            timestamp + "\n" + body,
          ).digest("hex"),
        },
        body,
      }, 16384);
      let metadata;
      try {
        metadata = JSON.parse(r.bytes.toString("utf8"));
      } finally {
        r.bytes.fill(0);
      }
      const expiry = typeof metadata?.expiresAt === "string" &&
          /^\d{4}-\d{2}-\d{2}T/.test(metadata.expiresAt)
        ? Date.parse(metadata.expiresAt)
        : metadata?.expiresAt;
      check(
        metadata?.environment === "staging" && metadata.readOnly === true &&
          metadata.keyId === key.keyId &&
          Number.isSafeInteger(expiry) && expiry > now(),
        "rehearsal_reader_identity_rejected",
      );
      check(
        (metadata.projectRef === undefined ||
          metadata.projectRef === STAGING_REHEARSAL.projectRef) &&
          (metadata.r2Bucket === undefined ||
            metadata.r2Bucket === STAGING_REHEARSAL.r2Bucket) &&
          (metadata.kvNamespace === undefined ||
            metadata.kvNamespace === STAGING_REHEARSAL.kvNamespace),
        "rehearsal_reader_resource_rejected",
      );
      results.push({
        kind,
        keyId: metadata.keyId,
        environment: "staging",
        readOnly: true,
        expiresAt: new Date(expiry).toISOString(),
        projectRefProvided: metadata.projectRef !== undefined,
        resourceIdentityProvided: metadata.r2Bucket !== undefined &&
          metadata.kvNamespace !== undefined,
      });
    }
    return {
      status: "staging_readers_authenticated_metadata_only",
      observedAtUTC: new Date(now()).toISOString(),
      readers: results,
      usage: http.usage(),
      dataBodiesDownloaded: 0,
      dumpStarted: false,
      credentialsIssued: false,
      sourceRuntimeChanged: false,
      productionChanged: false,
    };
  } finally {
    secrets.forEach((x) => x.fill(0));
    http.close();
  }
}

export function prepareStagingRehearsal(
  inventory,
  readerProof,
  now = Date.now(),
  nativeProof,
) {
  assertMetadataOnly(inventory);
  assertMetadataOnly(readerProof);
  assertMetadataOnly(nativeProof);
  const fresh = (v) =>
    v && Number.isFinite(Date.parse(v.observedAtUTC)) &&
    now >= Date.parse(v.observedAtUTC) &&
    now - Date.parse(v.observedAtUTC) <= 1800000;
  check(
    fresh(inventory?.database) && fresh(inventory?.worker) &&
      fresh(readerProof),
    "rehearsal_evidence_not_current",
  );
  const db = inventory.database, w = inventory.worker, r = db.reader;
  check(
    db.environment === "staging" &&
      db.projectRef === STAGING_REHEARSAL.projectRef &&
      db.serverVersion >= 170000 && db.serverVersion < 180000 &&
      /^xfinder_db_bak_stg_\d{8}_[a-f0-9]{8}$/.test(r?.role || "") &&
      r.canLogin === true &&
      r.bypassRls === true && r.superuser === false &&
      Date.parse(r.expiresAt) > now,
    "rehearsal_database_identity_rejected",
  );
  check(
    db.unsafeTables === 0 && db.unsafeSequences === 0 &&
      db.unsafeDefiners === 0 &&
      db.managedTables === 3 && db.managedSequences === 1 &&
      db.nativePublicPreviouslyApproved === true,
    "rehearsal_database_scope_rejected",
  );
  check(
    w.environment === "staging" && w.script === STAGING_REHEARSAL.worker &&
      w.accountId === STAGING_REHEARSAL.accountId &&
      w.r2Bucket === STAGING_REHEARSAL.r2Bucket &&
      w.kvNamespace === STAGING_REHEARSAL.kvNamespace &&
      w.secretBindingCount === 1,
    "rehearsal_worker_binding_rejected",
  );
  check(
    readerProof.status === "staging_readers_authenticated_metadata_only" &&
      readerProof.readers?.length === 2 &&
      ["storage", "sites"].every((kind) =>
        readerProof.readers.some((x) =>
          x.kind === kind && x.environment === "staging" &&
          x.readOnly === true && typeof x.keyId === "string" &&
          Date.parse(x.expiresAt) > now
        )
      ),
    "rehearsal_source_authentication_required",
  );
  if (nativeProof) {
    check(
      fresh(nativeProof) &&
        nativeProof.status ===
          "staging_existing_login_and_native_client_ready" &&
        nativeProof.environment === "staging" &&
        nativeProof.projectRef === STAGING_REHEARSAL.projectRef &&
        nativeProof.role === r.role && nativeProof.readOnly === "on" &&
        nativeProof.tlsVerified === true &&
        nativeProof.nativeClientSelectOneVerified === true &&
        nativeProof.pinnedLocalImageOnly === true &&
        nativeProof.writeScope?.unsafe_tables === 0 &&
        nativeProof.writeScope?.unsafe_sequences === 0 &&
        nativeProof.writeScope?.managed_tables === 3 &&
        nativeProof.writeScope?.managed_sequences === 1,
      "rehearsal_native_login_proof_rejected",
    );
  }
  return Object.freeze({
    status: nativeProof
      ? "staging_wiring_and_native_clients_qualified_candidate_adapters_pending"
      : "staging_wiring_qualified_native_login_and_candidate_adapters_pending",
    environment: "staging",
    target: STAGING_REHEARSAL,
    role: r.role,
    existingReadersReusableWithinCurrentScope: true,
    newCredentialsRequiredByQualification: false,
    nativeLoginVerified: Boolean(nativeProof),
    dataCaptureEnabled: false,
    scheduleEnabled: false,
    blockers: Object.freeze([
      ...(!nativeProof
        ? ["recover_existing_database_login_and_verify_tls"]
        : []),
      "stage_specific_candidate_adapters_not_installed",
      "bounded_integrated_capture_restore_not_run",
    ]),
    nativePublicExceptionTransfersToProduction: false,
    productionContractRelaxed: false,
    productionChanged: false,
    fullServiceRpoRtoCertified: false,
  });
}
