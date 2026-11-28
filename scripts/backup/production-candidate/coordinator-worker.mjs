import { DurableObject } from "cloudflare:workers";
import { createBackupCoordinator } from "./coordinator-state.mjs";
import { limitedBody } from "./limited-body.mjs";
import { createSharedConsumptionAuthority } from "./shared-consumption.mjs";
import { reconcileMonthlyAdmission } from "./monthly-admission.mjs";

export class BackupCoordinator extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.coordinator = createBackupCoordinator(ctx.storage, {
      projectRef: env.PROJECT_REF,
      repository: env.BACKUP_REPOSITORY,
      requireInitialPoint: env.REQUIRE_CADENCE_BASELINE === "true",
      initialDatabaseCapturedAt: env.INITIAL_DATABASE_CAPTURED_AT,
      requireMonthlyAdmission: env.REQUIRE_MONTHLY_ADMISSION === "true",
    });
    this.sharedConsumption = createSharedConsumptionAuthority(ctx.storage, {
      accountReference: env.BILLING_ACCOUNT_REFERENCE,
      requireMonthlyAdmission: env.REQUIRE_MONTHLY_ADMISSION === "true",
    });
    ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS auth_nonces(role TEXT, nonce TEXT, expires INTEGER, PRIMARY KEY(role,nonce))",
    );
  }
  claim(input) {
    return this.coordinator.claim(input);
  }
  reserveShared(input) {
    return this.sharedConsumption.reserve(input);
  }
  assertShared(input) {
    return this.sharedConsumption.assertLive(input);
  }
  closeShared(input) {
    return this.sharedConsumption.close(input);
  }
  sharedBudgetStatus(input) {
    return this.sharedConsumption.status(input);
  }
  reconcileMonthly(input) {
    return reconcileMonthlyAdmission(this.ctx.storage, input);
  }
  assertLive(input) {
    return this.coordinator.assertLive(input.operationId);
  }
  authorizeSource(input) {
    return this.coordinator.authorizeSource(input);
  }
  closeSources(input) {
    return this.coordinator.closeSources(input.operationId);
  }
  complete(input) {
    return this.coordinator.complete(input);
  }
  fail(input) {
    return this.coordinator.fail(input);
  }
  monitorState() {
    return this.coordinator.monitorState();
  }
  reserveMonitor(input) {
    return this.coordinator.reserveMonitor(input);
  }
  prepareAlert(input) {
    return this.coordinator.prepareAlert(input);
  }
  ackAlert(input) {
    return this.coordinator.ackAlert(input);
  }
  claimAlert(input) {
    return this.coordinator.claimAlert(input);
  }
  consumeNonce({ role, nonce, at }) {
    this.ctx.storage.sql.exec("DELETE FROM auth_nonces WHERE expires < ?", at);
    if (
      this.ctx.storage.sql.exec(
        "SELECT 1 FROM auth_nonces WHERE role=? AND nonce=?",
        role,
        nonce,
      ).toArray().length
    ) return false;
    this.ctx.storage.sql.exec(
      "INSERT INTO auth_nonces VALUES(?,?,?)",
      role,
      nonce,
      at + 120000,
    );
    return true;
  }
}

const routes = {
  "/consumer/recovery/reconcile": ["recovery", "reconcileMonthly"],
  "/claim": ["runner", "claim"],
  "/assert": ["runner", "assertLive"],
  "/close": ["runner", "closeSources"],
  "/complete": ["runner", "complete"],
  "/fail": ["runner", "fail"],
  "/monitor-state": ["monitor", "monitorState"],
  "/authorize-storage": ["storage", "authorizeSource"],
  "/authorize-sites": ["sites", "authorizeSource"],
  "/reserve-monitor": ["monitor", "reserveMonitor"],
  "/prepare-alert": ["monitor", "prepareAlert"],
  "/ack-alert": ["monitor", "ackAlert"],
  "/claim-alert": ["monitor", "claimAlert"],
  "/commission-monitor": ["recovery", "commissionMonitor"],
};
for (const participant of ["staging", "vault", "recovery"]) {
  routes["/consumer/" + participant + "/reserve"] = [
    participant,
    "reserveShared",
  ];
  routes["/consumer/" + participant + "/assert"] = [
    participant,
    "assertShared",
  ];
  routes["/consumer/" + participant + "/close"] = [participant, "closeShared"];
  routes["/consumer/" + participant + "/status"] = [
    participant,
    "sharedBudgetStatus",
  ];
}
export default {
  async fetch(request, env) {
    const reply = (status, value) =>
      Response.json(value, {
        status,
        headers: { "cache-control": "no-store" },
      });
    if (env.COORDINATOR_ENABLED !== "true") {
      return reply(503, { status: "coordinator_disabled" });
    }
    try {
      const url = new URL(request.url), route = routes[url.pathname];
      if (
        !route || url.search || request.method !== "POST" ||
        request.headers.has("origin") || request.headers.has("cookie")
      ) return reply(403, { status: "protocol_denied" });
      const [role, method] = route;
      const sharedConsumer = ["staging", "vault", "recovery"].includes(role);
      if (sharedConsumer && env.SHARED_CONSUMERS_ENABLED !== "true") {
        return reply(503, { status: "shared_consumers_disabled" });
      }
      if (
        role === "runner" && url.pathname === "/claim" &&
        env.CAPTURE_ENABLED !== "true"
      ) return reply(503, { status: "capture_disabled" });
      const timestamp = request.headers.get("x-coordinator-time"),
        nonce = request.headers.get("x-coordinator-nonce"),
        sig = request.headers.get("x-coordinator-signature");
      if (
        !/^\d{13}$/.test(timestamp || "") ||
        Math.abs(Date.now() - Number(timestamp)) > 60000 ||
        !/^[a-f0-9-]{36}$/.test(nonce || "") ||
        !/^[a-f0-9]{64}$/.test(sig || "")
      ) return reply(403, { status: "authentication_denied" });
      const bytes = await limitedBody(request, 16384);
      const body = new TextDecoder("utf8", { fatal: true }).decode(bytes),
        secret = env["COORDINATOR_" + role.toUpperCase() + "_KEY"];
      const expiry = Date.parse(
        env["COORDINATOR_" + role.toUpperCase() + "_EXPIRES_AT"],
      );
      if (
        typeof secret !== "string" || secret.length < 32 ||
        !(expiry > Date.now()) || expiry - Date.now() > 90 * 86400000
      ) return reply(503, { status: "credential_unavailable_or_expired" });
      const key = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["verify"],
      );
      if (
        !await crypto.subtle.verify(
          "HMAC",
          key,
          Uint8Array.from(sig.match(/../g), (x) => parseInt(x, 16)),
          new TextEncoder().encode(
            "xfinder-backup-coordinator-v1\n" + timestamp + "\n" + nonce +
              "\n" + url.pathname + "\n" + body,
          ),
        )
      ) return reply(403, { status: "authentication_denied" });
      const stub = env.BACKUP_COORDINATOR.getByName(
        env.BILLING_ACCOUNT_REFERENCE,
      );
      if (!await stub.consumeNonce({ role, nonce, at: Date.now() })) {
        return reply(409, { status: "replay_denied" });
      }
      const input = JSON.parse(body);
      if (
        method === "reconcileMonthly" &&
        env.MONTHLY_RECONCILIATION_ENABLED !== "true"
      ) {
        return reply(503, { status: "monthly_reconciliation_disabled" });
      }
      if (method === "commissionMonitor") {
        if (
          env.MONITOR_COMMISSIONING_ENABLED !== "true" ||
          input?.operationId !== env.BACKUP_COMMISSIONING_ID ||
          !(Date.parse(env.BACKUP_COMMISSIONING_EXPIRES_AT) > Date.now()) ||
          !env.MONITOR_COMMISSIONING?.check
        ) return reply(503, { status: "monitor_commissioning_disabled" });
        return reply(200, await env.MONITOR_COMMISSIONING.check(input));
      }
      if (sharedConsumer) {
        if (
          !input || Array.isArray(input) ||
          (input.participant !== undefined && input.participant !== role) ||
          (input.accountReference !== undefined &&
            input.accountReference !== env.BILLING_ACCOUNT_REFERENCE)
        ) {
          return reply(403, { status: "consumer_identity_denied" });
        }
        input.participant = role;
        input.accountReference = env.BILLING_ACCOUNT_REFERENCE;
      }
      if (role === "storage" || role === "sites") input.kind = role;
      return reply(200, await stub[method](input));
    } catch (error) {
      return reply(409, {
        status: "blocked",
        code: /^[a-z_]{1,100}$/.test(error.safeCode || "")
          ? error.safeCode
          : "coordinator_request_failed",
      });
    }
  },
};
