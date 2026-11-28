import { readFile } from "node:fs/promises";
import { createHmac, timingSafeEqual } from "node:crypto";
import { Buffer } from "node:buffer";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as age from "age-encryption";
import { recordRecoveryAttempt } from "./recovery-evidence.mjs";

const check = (value, code) => {
  if (!value) throw Object.assign(new Error(code), { safeCode: code });
};
export function verifyNativeJwtRecovery(data) {
  check(
    data?.format === "xfinder-native-jwt-recovery-v1" &&
      data.environment === "staging" &&
      data.projectRef === "qlwmpfdvctjutstrfloo" &&
      data.credential?.name === "postgrest.jwt_secret" &&
      data.rotationPerformed === false,
    "native_jwt_scope_denied",
  );
  check(
    typeof data.credential.value === "string" &&
      data.credential.value.length >= 32 &&
      data.credential.value.length <= 4096 &&
      !/[\s<>*]/.test(data.credential.value) &&
      typeof data.legacyAnon === "string" && data.legacyAnon.length <= 16384,
    "native_jwt_material_invalid",
  );
  const parts = data.legacyAnon.split(".");
  check(parts.length === 3, "native_jwt_token_invalid");
  const header = JSON.parse(Buffer.from(parts[0], "base64url")),
    claims = JSON.parse(Buffer.from(parts[1], "base64url"));
  check(
    header.alg === "HS256" && claims.ref === data.projectRef &&
      claims.role === "anon" &&
      Number.isFinite(claims.exp) && claims.exp * 1000 > Date.now(),
    "native_jwt_claims_denied",
  );
  const expected = createHmac("sha256", data.credential.value).update(
      parts[0] + "." + parts[1],
    ).digest(),
    actual = Buffer.from(parts[2], "base64url");
  try {
    check(
      actual.length === expected.length && timingSafeEqual(actual, expected),
      "native_jwt_signature_invalid",
    );
  } finally {
    expected.fill(0);
    actual.fill(0);
  }
  check(
    typeof data.credential.issuerId === "string" &&
      /^[a-f0-9-]{36}$/.test(data.credential.issuerId),
    "native_jwt_issuer_metadata_required",
  );
  return {
    status: "passed",
    environment: "staging",
    projectRef: data.projectRef,
    name: data.credential.name,
    issuerId: data.credential.issuerId,
    originalLegacySignatureVerified: true,
    tokensIssued: 0,
    rotationPerformed: false,
    liveAuthenticationValidated: false,
    allSigningKeysRecovered: false,
    secretValuesReported: false,
    credentialDigestsReported: false,
    fullServiceRpoRtoCertified: false,
  };
}

export async function decryptNativeJwtRecovery(
  { password, encryptedIdentity, ciphertext },
) {
  check(
    typeof password === "string" && password.length >= 20 &&
      password.length <= 4096 &&
      encryptedIdentity.length > 0 && encryptedIdentity.length <= 16384 &&
      ciphertext.length > 0 && ciphertext.length <= 65536,
    "native_jwt_input_denied",
  );
  const unlock = new age.Decrypter();
  unlock.addPassphrase(password);
  const identity = (await unlock.decrypt(encryptedIdentity, "text")).trim();
  const decrypt = new age.Decrypter();
  decrypt.addIdentity(identity);
  const clear = await decrypt.decrypt(ciphertext);
  try {
    return verifyNativeJwtRecovery(
      JSON.parse(Buffer.from(clear).toString("utf8")),
    );
  } finally {
    clear.fill(0);
  }
}

async function main() {
  globalThis.fetch = async () => {
    throw Error("offline_network_denied");
  };
  const directory = new URL(".", import.meta.url);
  let phase = "owner_input";
  try {
    const parts = [];
    let length = 0;
    for await (const part of process.stdin) {
      length += part.length;
      check(length <= 16384, "native_jwt_input_denied");
      parts.push(part);
    }
    const bytes = Buffer.concat(parts),
      input = JSON.parse(bytes.toString("utf8"));
    bytes.fill(0);
    parts.forEach((part) => part.fill(0));
    const started = Date.now();
    phase = "decrypt_native_jwt";
    const validation = await decryptNativeJwtRecovery({
      password: input.password,
      encryptedIdentity: await readFile(new URL("identity.age", directory)),
      ciphertext: await readFile(new URL("native-jwt.age", directory)),
    });
    input.password = undefined;
    await recordRecoveryAttempt(directory, {
      status: "passed",
      at: new Date().toISOString(),
      scope: "offline_native_supabase_legacy_jwt_recovery",
      environment: "staging",
      validation,
      totalSeconds: Math.ceil((Date.now() - started) / 1000),
      downloadedBytes: 0,
      providerApiAccess: false,
      dpapiUsed: false,
      passwordStored: false,
      credentialValuesReported: false,
      hostPlaintextFiles: false,
      productionChanged: false,
      sourceWrites: false,
      fullServiceRpoRtoCertified: false,
    }, { latestName: "native-jwt-recovery-evidence.json" });
    console.log(
      JSON.stringify({
        status: "passed",
        downloadedBytes: 0,
        secretValuesReported: false,
      }),
    );
  } catch (error) {
    await recordRecoveryAttempt(directory, {
      status: "pending",
      at: new Date().toISOString(),
      phase,
      code: error.safeCode || "details_suppressed",
      downloadedBytes: 0,
      credentialValuesReported: false,
      productionChanged: false,
    }, { latestName: "native-jwt-recovery-evidence.json" });
    console.error(
      JSON.stringify({ status: "pending", phase, detailsSuppressed: true }),
    );
    process.exitCode = 1;
  }
}
if (
  process.argv[1] &&
  fileURLToPath(import.meta.url) ===
    fileURLToPath(pathToFileURL(process.argv[1]))
) await main();
