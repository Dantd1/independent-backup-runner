// Keep terminal reports separate so reopening a spent cost gate cannot erase a real run.
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export async function recordRecoveryAttempt(directory, report, {
  attemptId = randomUUID(),
  latestName = "functional-recovery-evidence.json",
} = {}) {
  if (
    !/^[a-f0-9-]{36}$/.test(attemptId) ||
    !/^[a-z][a-z0-9-]+\.json$/.test(latestName)
  ) {
    throw new Error("recovery_evidence_path_denied");
  }
  if (
    !Number.isFinite(Date.parse(report?.at)) ||
    !["passed", "pending", "failed"].includes(report.status) ||
    !Number.isSafeInteger(report.downloadedBytes) || report.downloadedBytes < 0
  ) {
    throw new Error("recovery_evidence_invalid");
  }
  const dir = directory instanceof URL ? fileURLToPath(directory) : directory;
  await mkdir(dir, { recursive: true });
  const value = { ...report, attemptId };
  const text = JSON.stringify(value, null, 2) + "\n";
  const archive = join(dir, "functional-attempt-" + attemptId + ".json");
  await writeFile(archive, text, { flag: "wx", mode: 0o600 });
  let latestUpdated = false;
  if (report.status === "passed" || report.downloadedBytes > 0) {
    const latest = join(dir, latestName);
    let previous;
    try {
      previous = JSON.parse(await readFile(latest, "utf8"));
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    if (!previous || Date.parse(previous.at) <= Date.parse(report.at)) {
      const temporary = join(dir, "evidence-" + attemptId + ".tmp");
      await writeFile(temporary, text, { flag: "wx", mode: 0o600 });
      await rename(temporary, latest);
      latestUpdated = true;
    }
  }
  return { attemptId, latestUpdated };
}
