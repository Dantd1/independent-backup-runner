import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { Buffer } from "node:buffer";
import * as age from "age-encryption";
import { recoverNativeJwtThroughLedger } from "../ledger-native-recovery.mjs";
import { createSharedConsumptionAuthority } from "../production-candidate/shared-consumption.mjs";
import { reconcileMonthlyAdmission } from "../production-candidate/monthly-admission.mjs";
import {
  recoverNativeJwtFromB2,
  validateNativeJwtReader,
  validateNativeJwtTarget,
} from "../native-jwt-remote-recovery.mjs";
const issuerId = "11111111-1111-4111-8111-111111111111";
const target = () => ({
  format: "xfinder-native-jwt-remote-target-v1",
  environment: "staging",
  projectRef: "qlwmpfdvctjutstrfloo",
  issuerId,
  object: "staging/credentials/supabase-native-jwt/fixture/native-jwt.age",
  fileId: "fixture_file_id",
  bytes: 812,
  retainUntilUTC: new Date(Date.now() + 86400000).toISOString(),
});
const auth = () => ({
  accountId: "6e1601a41fe5",
  applicationKeyExpirationTimestamp: Date.now() + 86400000,
  authorizationToken: "synthetic-access",
  apiInfo: {
    storageApi: {
      apiUrl: "https://api005.backblazeb2.com",
      downloadUrl: "https://f005.backblazeb2.com",
      allowed: {
        buckets: [{ id: "06ceb12620a1fa94a11f0e15" }],
        namePrefix: "staging/",
        capabilities: [
          "readFiles",
          "listFiles",
          "readFileRetentions",
          "listBuckets",
          "listAllBucketNames",
        ],
      },
    },
  },
});
test("remote target refuses production, traversal, unrelated objects and excessive budgets", () => {
  validateNativeJwtTarget(target(), 16384);
  for (
    const mutate of [
      (t) => t.environment = "production",
      (t) => t.object = "production/credentials/key.age",
      (t) => t.object += "/../other",
      (t) => t.fileId = "bad?token",
      (t) => t.bytes = 16385,
    ]
  ) {
    const t = target();
    mutate(t);
    assert.throws(() => validateNativeJwtTarget(t, 16384));
  }
  assert.throws(() => validateNativeJwtTarget(target(), 16385));
});
test("remote authorization refuses write access, shared scopes, expired keys and unrelated endpoints", () => {
  validateNativeJwtReader(auth());
  for (
    const mutate of [
      (a) => a.apiInfo.storageApi.allowed.capabilities.push("writeFiles"),
      (a) => a.apiInfo.storageApi.allowed.namePrefix = "",
      (a) => a.applicationKeyExpirationTimestamp = 0,
      (a) => a.apiInfo.storageApi.downloadUrl = "https://production.example",
      (a) => a.apiInfo.storageApi.downloadUrl = "http://f005.backblazeb2.com",
    ]
  ) {
    const a = auth();
    mutate(a);
    assert.throws(() => validateNativeJwtReader(a));
  }
});
test("bounded remote recovery decrypts only the retained staging key and blocks oversized responses", async () => {
  const password = "synthetic remote recovery password for unit test";
  const identity = await age.generateIdentity(),
    recipient = await age.identityToRecipient(identity);
  const encrypt = async (data) => {
    const e = new age.Encrypter();
    e.addRecipient(recipient);
    return e.encrypt(JSON.stringify(data));
  };
  const e = new age.Encrypter();
  e.setPassphrase(password);
  const encryptedIdentity = await e.encrypt(identity);
  const encryptedReader = await encrypt({
    keyId: "0056e1601a41fe50000000005",
    applicationKey: "synthetic-reader-key",
  });
  const secret = "synthetic-native-JWT-secret-for-bounded-remote-test";
  const head = Buffer.from(JSON.stringify({ alg: "HS256" })).toString(
      "base64url",
    ),
    body = Buffer.from(
      JSON.stringify({
        ref: "qlwmpfdvctjutstrfloo",
        role: "anon",
        exp: Math.floor(Date.now() / 1000) + 3600,
      }),
    ).toString("base64url");
  const ciphertext = await encrypt({
    format: "xfinder-native-jwt-recovery-v1",
    environment: "staging",
    projectRef: "qlwmpfdvctjutstrfloo",
    credential: { name: "postgrest.jwt_secret", issuerId, value: secret },
    legacyAnon: head + "." + body + "." +
      createHmac("sha256", secret).update(head + "." + body).digest(
        "base64url",
      ),
    rotationPerformed: false,
  });
  const t = { ...target(), bytes: ciphertext.length };
  let calls = 0, counted = 0, oversized = false;
  const fetchImpl = async (url, options) => {
    calls++;
    assert.equal(options.redirect, "error");
    if (url.endsWith("b2_authorize_account")) return Response.json(auth());
    if (url.endsWith("b2_get_file_info")) {
      return Response.json({
        fileId: t.fileId,
        fileName: t.object,
        contentLength: t.bytes,
        fileRetention: {
          value: {
            mode: "compliance",
            retainUntilTimestamp: Date.parse(t.retainUntilUTC),
          },
        },
      });
    }
    assert.ok(
      url.startsWith(
        "https://f005.backblazeb2.com/b2api/v4/b2_download_file_by_id?fileId=",
      ),
    );
    return new Response(ciphertext, {
      headers: {
        "content-length": String(oversized ? 65536 : t.bytes),
        "x-bz-file-id": t.fileId,
        "x-bz-file-name": encodeURIComponent(t.object),
      },
    });
  };
  const options = {
    password,
    encryptedIdentity,
    encryptedReader,
    target: t,
    maxDownloadBytes: 16384,
    fetchImpl,
    onDownload: (n) => {
      counted = n;
    },
  };
  const result = await recoverNativeJwtFromB2(options);
  assert.equal(result.validation.originalLegacySignatureVerified, true);
  assert.equal(result.validation.tokensIssued, 0);
  assert.equal(result.validation.fullServiceRpoRtoCertified, false);
  assert.equal(counted, t.bytes);
  assert.equal(calls, 3);
  // Exercise the actual recovered-key program through the new shared entry.
  const data = new Map();
  const store = {
    get: (key) => data.get(key),
    transaction: (fn) =>
      fn({
        get: (key) => data.get(key),
        put: (key, value) => data.set(key, value),
      }),
  };
  const at = Date.now(), month = new Date(at).toISOString().slice(0, 7);
  await reconcileMonthlyAdmission(store, {
    requestId: "native-recovery-opening",
    monthUTC: month,
    providerObservedAtUTC: new Date(at - 1000).toISOString(),
    validUntilUTC: new Date(at + 3600000).toISOString(),
    reportedMonthSpendUpperMicroUSD: 1000000,
    coverageRevision: "a".repeat(40),
    coveredParticipants: [
      "staging",
      "production",
      "monitor",
      "vault",
      "recovery",
    ],
  }, at);
  const authority = createSharedConsumptionAuthority(store, {
    accountReference: "synthetic",
    requireMonthlyAdmission: true,
  });
  const env = {
    SHARED_BUDGET_REQUIRED: "true",
    SHARED_BUDGET_MODE: "ledger",
    SHARED_BUDGET_URL: "https://coordinator.invalid",
    SHARED_BUDGET_KEY: "synthetic-only-key-for-local-tests",
    SHARED_BUDGET_BINDING: JSON.stringify({
      participant: "recovery",
      accountReference: "synthetic",
      limits: {
        "remote-recovery": {
          maxRequests: 4,
          maxDownloadBytes: 65536,
          maxUploadBytes: 4096,
          otherCostUpperMicroUSD: 0,
        },
      },
    }),
  };
  const metered = await recoverNativeJwtThroughLedger(options, {
    env,
    operationId: "approved-native-recovery",
    fetcher: async (url, options) => {
      if (new URL(url).hostname !== "coordinator.invalid") {
        return fetchImpl(url, options);
      }
      const method = new URL(url).pathname.split("/").at(-1),
        input = JSON.parse(options.body);
      return Response.json(
        await authority
          [
            {
              status: "status",
              reserve: "reserve",
              assert: "assertLive",
              close: "close",
            }[method]
          ](input),
      );
    },
  });
  assert.equal(metered.executed, true);
  assert.equal(metered.value.validation.originalLegacySignatureVerified, true);
  assert.equal(
    data.get(
      "shared-consumer/recovery-approved-native-recovery-remote-recovery",
    ).closed,
    true,
  );
  assert(data.get("monthly-backup-budget/" + month).reservedMicroUSD > 0);
  oversized = true;
  counted = 0;
  await assert.rejects(recoverNativeJwtFromB2(options), {
    safeCode: "native_remote_download_identity_failed",
  });
  assert.equal(counted, 0);
  calls = 0;
  await assert.rejects(
    recoverNativeJwtFromB2({
      ...options,
      target: { ...t, environment: "production" },
    }),
  );
  assert.equal(calls, 0);
});
