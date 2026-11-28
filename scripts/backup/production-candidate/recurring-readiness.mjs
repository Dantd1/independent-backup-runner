import { requireSafe as check } from "./http.mjs";

// Metadata-only commissioning contract; never dispatches or changes a flag.
export function productionRecurringReadiness(input) {
  const required = [
    "monthlyLedgerIntegrated",
    "freshSharedCapacityVerified",
    "controllerLeaseAndClosureVerified",
    "healthReaderRecovered",
    "productionHealthProducerVerified",
    "alertDeliveryVerified",
    "kitCustodyConfirmed",
  ];
  return {
    status: required.every((key) => input?.[key] === true)
      ? "ready_for_specific_activation_approval"
      : "activation_blocked",
    missing: required.filter((key) => input?.[key] !== true),
    activationAuthorized: false,
    scheduleEnabled: false,
    productionChanged: false,
  };
}

export function assessProductionBackupHealth(
  health,
  now = Date.now(),
  projectRef = "ozryyalyaquujtfaudzi",
) {
  check(
    health?.format === "xfinder-production-backup-health-v1" &&
      health.environment === "production" &&
      health.projectRef === projectRef,
    "production_health_identity_required",
  );
  const completed = Date.parse(health.completedAt),
    database = Date.parse(health.databaseCapturedAt),
    files = Date.parse(health.filesCapturedAt);
  check(
    [completed, database, files, now].every(Number.isFinite) &&
      database <= completed && files <= completed && completed <= now &&
      Number.isSafeInteger(health.tables) && health.tables > 0 &&
      Number.isSafeInteger(health.files) && health.files > 0 &&
      health.complete === true && health.exportersClosed === true &&
      health.fullServiceRpoRtoCertified !== true,
    "production_complete_closed_health_required",
  );
  const ageSeconds = Math.floor((now - Math.min(database, files)) / 1000);
  return {
    state: ageSeconds >= 86400
      ? "rpo_exceeded"
      : ageSeconds >= 79200
      ? "critical"
      : ageSeconds >= 57600
      ? "late"
      : "healthy",
    ageSeconds,
    rpo24hCurrentlyMet: ageSeconds < 86400,
    restorationCertifiedByHealth: false,
  };
}
