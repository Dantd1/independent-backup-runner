import {
  preflightCandidate,
  productionContract,
  validateBindings,
} from "./policy.mjs";
import {
  createAuthenticatedReadTransport,
  requireSafe as check,
} from "./http.mjs";
import { createNativeDatabase } from "./native.mjs";
import { createB2Destination, createB2Reader } from "./b2.mjs";
import { seedSourceBatches } from "./seed.mjs";
import { captureIncrementalArchive } from "./incremental.mjs";
import { INSPECT_DATABASE_SQL } from "./database.mjs";
import { assertNativeProfile } from "./native-profile.mjs";
import * as age from "age-encryption";
import { randomUUID } from "node:crypto";
import { storagePartitionCap } from "../account-partitions.mjs";

export async function createProductionRuntime(
  config,
  {
    command,
    env = process.env,
    limits,
    expiresAt,
    nativeFactory = createNativeDatabase,
    recurringLease,
  },
) {
  const buffers = [];
  let native, source, destination, leaseTimer, leasePoll;
  const deadlineFetch = async (url, options = {}) => {
    if (recurringLease) await recurringLease.assertLive();
    const remaining = expiresAt - Date.now();
    check(
      Number.isFinite(remaining) && remaining > 0,
      "production_operation_window_expired",
    );
    return fetch(url, {
      ...options,
      signal: AbortSignal.any(
        [options.signal, AbortSignal.timeout(Math.ceil(remaining))].filter(
          Boolean,
        ),
      ),
    });
  };
  const secret = (name, hex = false) => {
    check(
      typeof env[name] === "string" && env[name].length >= 16 &&
        (!hex || /^[a-f0-9]{64}$/.test(env[name])),
      "production_runtime_secret_missing",
    );
    const value = Buffer.from(env[name], hex ? "hex" : "utf8");
    buffers.push(value);
    return value;
  };
  try {
    if (recurringLease) {
      await recurringLease.assertLive();
      const abortRuntime = () => {
        source?.close();
        destination?.close();
        void native?.close().catch(() => {});
      };
      leaseTimer = setTimeout(
        abortRuntime,
        Math.max(1, expiresAt - Date.now()),
      );
      let checking = false;
      leasePoll = setInterval(async () => {
        if (checking) return;
        checking = true;
        try {
          await recurringLease.assertLive();
        } catch {
          clearInterval(leasePoll);
          abortRuntime();
        } finally {
          checking = false;
        }
      }, 5000);
    }
    source = createAuthenticatedReadTransport(config, {
      keys: {
        storage: secret("PRODUCTION_STORAGE_HMAC_HEX", true),
        sites: secret("PRODUCTION_SITES_HMAC_HEX", true),
      },
      maxRequests: limits.sourceLimits.maxRequests,
      maxBytes: limits.sourceLimits.maxBytes,
      timeoutMs: 45000,
      fetcher: deadlineFetch,
      operationId: recurringLease?.operationId,
    });
    destination = (command === "probe" ? createB2Reader : createB2Destination)(
      config,
      {
        keys: {
          Reader: secret("PRODUCTION_B2_READER"),
          ...(command === "probe"
            ? {}
            : { Writer: secret("PRODUCTION_B2_WRITER") }),
        },
        maxRequests: limits.maxDestinationRequests,
        maxBytes: limits.maxDestinationBytes,
        maxUploadBytes: limits.maxUploadBytes,
        timeoutMs: 45000,
        fetcher: deadlineFetch,
      },
    );
    if (command !== "seed") {
      native = await nativeFactory(config, {
        connection: {
          host: env.PRODUCTION_DB_HOST,
          user: env.PRODUCTION_DB_USER,
          port: 5432,
          database: "postgres",
          password: secret("PRODUCTION_DB_PASSWORD"),
        },
        caFile: env.PRODUCTION_DB_CA_FILE,
        binary: env.PRODUCTION_PG_DUMP,
        timeoutMs: 600000,
        includeRecoveryContext: true,
        // Reuse the native format qualified in staging. Managed Auth cannot be
        // captured by the superseded selective-grants profile on hosted Supabase.
        dumpProfile: "legacy-v1",
      });
    }
    if (recurringLease) await recurringLease.assertLive();
    return {
      native,
      request: source.request,
      destination,
      sourceUsage: source.usage,
      async close() {
        clearTimeout(leaseTimer);
        clearInterval(leasePoll);
        try {
          source?.close();
          destination?.close();
          await native?.close();
        } finally {
          buffers.forEach((b) => b.fill(0));
        }
      },
    };
  } catch (error) {
    clearTimeout(leaseTimer);
    clearInterval(leasePoll);
    try {
      source?.close();
      destination?.close();
      await native?.close();
    } finally {
      buffers.forEach((b) => b.fill(0));
    }
    throw error;
  }
}

// An executable review entry, separate from preparation run.mjs. No schedule,
// deployment, credential creation or approval is inferred from calling it.
export async function runProductionOperation(command, config, {
  execution,
  env,
  now = Date.now(),
  runtimeFactory = createProductionRuntime,
  recurringLease,
} = {}) {
  check(
    ["plan", "probe", "seed", "capture"].includes(command),
    "production_operation_rejected",
  );
  if (command !== "plan" && config.quota?.recurringMonthlyBudget) {
    check(
      recurringLease?.operationId ===
          config.quota.recurringMonthlyBudget.operationId &&
        typeof recurringLease.assertLive === "function",
      "monthly_budget_live_authority_required",
    );
    await recurringLease.assertLive();
  }
  const preflight = preflightCandidate(config, now);
  if (command === "plan") {
    return { ...preflight, executableEntry: true, productionChanged: false };
  }
  if (preflight.status !== "preparation_contract_verified") {
    throw Object.assign(Error("production_operation_preflight_rejected"), {
      safeCode: "production_operation_preflight_rejected",
      preflightReasons: preflight.blocked,
    });
  }
  const contract = productionContract(config.anchors);
  validateBindings(contract, config.observed);
  if (command === "seed" || command === "capture") {
    const partitions = config.quota.accountPartitions;
    storagePartitionCap(partitions, contract.production.b2Name);
    check(
      partitions.buckets.some((b) => b.name === contract.staging.b2Name),
      "production_staging_partition_missing",
    );
  }
  const approval = execution?.approval;
  check(
    approval?.environment === "production" &&
      approval.projectRef === contract.production.projectRef &&
      approval.repository === contract.production.repository &&
      approval.operation === command && approval.approved === true &&
      Date.parse(approval.expiresAt) > now &&
      Date.parse(approval.expiresAt) - now <= 1800000,
    "production_operation_approval_required",
  );
  const limits = execution.limits;
  check(
    limits &&
      [
        limits.maxDestinationRequests,
        limits.maxDestinationBytes,
        limits.maxUploadBytes,
        limits.maxDumpBytes,
        limits.sourceLimits?.maxRequests,
        limits.sourceLimits?.maxBytes,
        limits.sourceLimits?.maxObjectBytes,
      ].every((n) => Number.isSafeInteger(n) && n > 0),
    "production_operation_limits_required",
  );
  check(
    typeof execution.recipient === "string" &&
      execution.recipient.startsWith("age1") &&
      typeof execution.keyVersion === "string" &&
      execution.keyVersion.length > 0,
    "production_operation_recipient_required",
  );
  let runtime;
  try {
    runtime = await runtimeFactory(config, {
      command,
      env,
      limits,
      expiresAt: Date.parse(approval.expiresAt),
      recurringLease,
    });
    if (command === "probe") {
      const metas = [];
      for (const source of ["storage", "sites"]) {
        const response = await runtime.request({
          source,
          operation: "metadata",
        });
        check(response.ok, "production_metadata_probe_failed");
        const meta = await response.json();
        const c = config.observed.credentials[source];
        check(
          meta.environment === "production" && meta.readOnly === true &&
            meta.keyId === c.issuerId && Date.parse(meta.expiresAt) > now &&
            (source === "storage"
              ? meta.projectRef === contract.production.projectRef
              : meta.r2Bucket === contract.production.r2Bucket &&
                meta.kvNamespace === contract.production.kvNamespace),
          "production_metadata_probe_identity_rejected",
        );
        metas.push(source);
      }
      await runtime.native.sql.begin(
        "isolation level repeatable read read only",
        async (tx) => {
          await tx.unsafe(
            "set local row_security=off;set local search_path=pg_catalog",
          );
          const [audit] = await tx.unsafe(INSPECT_DATABASE_SQL);
          check(
            audit?.marker?.environment === "production" &&
              audit.marker.project_ref === contract.production.projectRef &&
              audit.role === config.observed.credentials.database.issuerId &&
              audit.read_only === "on",
            "production_probe_database_identity_rejected",
          );
          assertNativeProfile(config, audit);
          const rights = audit.privileges;
          check(
            audit.isolation === "repeatable read" && audit.version >= 170000 &&
              audit.version < 180000 && audit.unexpected_memberships === 0 &&
              rights?.super === false && rights.bypass === true &&
              rights.createRole === false && rights.createDb === false &&
              rights.replication === false && rights.expires === true,
            "production_probe_database_privileges_rejected",
          );
        },
      );
      await runtime.destination.inspect(
        contract.production.prefix + "probe/nonexistent.age",
      );
      return {
        status: "production_read_probes_passed",
        sourcesVerified: metas.length,
        capturePerformed: false,
        destinationWrites: 0,
        productionChanged: false,
      };
    }
    const retainUntil = Date.parse(execution.retainUntil);
    check(
      retainUntil > now && retainUntil <= now + 31 * 86400000,
      "production_retention_window_rejected",
    );
    const receiptReserve = command === "capture" ? 256 * 1024 : 0;
    const executionConfig = receiptReserve
      ? {
        ...config,
        quota: {
          ...config.quota,
          downloadRemainingBytes: config.quota.downloadRemainingBytes -
            receiptReserve,
          b2: {
            ...config.quota.b2,
            planned: {
              classB: config.quota.b2.planned.classB - 4,
              classC: config.quota.b2.planned.classC - 4,
            },
          },
        },
      }
      : config;
    const options = {
      native: runtime.native,
      request: runtime.request,
      destination: runtime.destination,
      recipient: execution.recipient,
      keyVersion: execution.keyVersion,
      now,
      retainUntil,
      ...limits,
      maxUploadBytes: limits.maxUploadBytes - receiptReserve,
      batchOptions: execution.batchOptions,
      reserveRestore: true,
    };
    const result = command === "seed"
      ? await seedSourceBatches(executionConfig, {
        ...options,
        maxNewPacks: execution.maxNewPacks,
      })
      : await captureIncrementalArchive(executionConfig, options);
    let encryptedReceiptRef;
    if (command === "capture") {
      const plain = Buffer.from(JSON.stringify({
        format: "xfinder-production-receipt-v1",
        environment: "production",
        projectRef: contract.production.projectRef,
        completedAt: new Date().toISOString(),
        manifestRef: result.manifestRef,
        capturedAt: result.capturedAt,
      }));
      let ciphertext, readback;
      try {
        check(plain.length <= 65536, "production_receipt_size_rejected");
        const cipher = new age.Encrypter();
        cipher.addRecipient(execution.recipient);
        ciphertext = Buffer.from(await cipher.encrypt(plain));
        const name = contract.production.prefix + "receipts/" +
          new Date(now).toISOString().replace(/[:.]/g, "-") + "-" +
          randomUUID() + ".age";
        encryptedReceiptRef = await runtime.destination.put(
          name,
          ciphertext,
          retainUntil,
        );
        await runtime.destination.verifyRetentionVersion(
          encryptedReceiptRef,
          retainUntil,
        );
        readback = await runtime.destination.getVersion(
          encryptedReceiptRef,
          ciphertext.length,
        );
        check(
          ciphertext.equals(readback),
          "production_receipt_readback_failed",
        );
      } finally {
        plain.fill(0);
        ciphertext?.fill(0);
        readback?.fill(0);
      }
    }
    return {
      ...result,
      ...(command === "capture"
        ? { status: "production_archive_captured" }
        : {}),
      ...(encryptedReceiptRef ? { encryptedReceiptRef } : {}),
      sourceUsage: runtime.sourceUsage?.(),
      destinationUsage: runtime.destination.usage?.(),
      productionApplicationChanged: false,
      fullServiceRpoRtoCertified: false,
    };
  } finally {
    await runtime?.close();
  }
}
