import { requireSafe as check } from "./http.mjs";
export const MONITOR_STATES = [
  "healthy",
  "late",
  "critical",
  "rpo_exceeded",
  "backup_failed",
  "health_unavailable",
  "budget_blocked",
  "budget_attention",
  "coordinator_unavailable",
];
export function createMonitorOutbox(storage, { now = Date.now } = {}) {
  const id = (v) => typeof v === "string" && /^[a-z0-9-]{1,100}$/.test(v);
  return {
    async prepareAlert({ state }) {
      check(MONITOR_STATES.includes(state), "monitor_state_rejected");
      return storage.transaction(async (tx) => {
        const pending = await tx.get("monitor-pending");
        if (pending) return pending;
        const previous = await tx.get("monitor-delivered");
        if (previous === state) return null;
        if (previous === undefined && state === "healthy") {
          await tx.put("monitor-delivered", state);
          return null;
        }
        const event = {
          id: crypto.randomUUID(),
          state,
          previous: previous ?? "unknown",
          observedAt: new Date(now()).toISOString(),
          phase: "pending",
        };
        await tx.put("monitor-pending", event);
        return event;
      });
    },
    async claimAlert({ eventId }) {
      check(id(eventId), "monitor_event_id_required");
      return storage.transaction(async (tx) => {
        const pending = await tx.get("monitor-pending");
        check(pending?.id === eventId, "monitor_claim_binding_rejected");
        if (pending.phase !== "pending") {
          return { execute: false, status: "delivery_confirmation_pending" };
        }
        pending.phase = "sending";
        await tx.put("monitor-pending", pending);
        return { execute: true };
      });
    },
    async ackAlert({ eventId, accepted }) {
      check(accepted === true && id(eventId), "monitor_delivery_ack_required");
      return storage.transaction(async (tx) => {
        const pending = await tx.get("monitor-pending");
        check(
          pending?.id === eventId && pending.phase === "sending",
          "monitor_ack_binding_rejected",
        );
        await tx.put("monitor-delivered", pending.state);
        await tx.put("monitor-pending", null);
        return { acknowledged: true };
      });
    },
  };
}
