import { createHash } from "node:crypto";
import { Buffer } from "node:buffer";
import { requireSafe as check } from "./http.mjs";

export const reviewedStagingWorkflowBlob =
  "5511bcb4a0706acc8fdde5c6cea6009f4711d489";
export function prepareStagingWorkflow(source) {
  const bytes = Buffer.from(source);
  const blob = createHash("sha1").update("blob " + bytes.length + "\0").update(
    bytes,
  ).digest("hex");
  check(
    blob === reviewedStagingWorkflowBlob,
    "staging_workflow_drift_review_required",
  );
  const lines = source.split("\n"), edits = [];
  for (let i = 0; i < lines.length; i++) {
    if (!/run: node run\.mjs /.test(lines[i])) continue;
    let at = i - 1;
    while (at >= 0 && !/^ {8}env:\s*$/.test(lines[at])) at--;
    check(at >= 0, "staging_command_environment_missing");
    edits.push(at + 1);
  }
  check(
    edits.length === 3 && new Set(edits).size === 3,
    "staging_command_inventory_changed",
  );
  const entries = [
    "          SHARED_BUDGET_REQUIRED: ${{ vars.SHARED_BUDGET_REQUIRED }}",
    "          SHARED_BUDGET_MODE: ledger",
    "          SHARED_BUDGET_URL: ${{ vars.SHARED_BUDGET_URL }}",
    "          SHARED_BUDGET_KEY: ${{ secrets.SHARED_BUDGET_KEY }}",
    "          SHARED_BUDGET_BINDING: ${{ vars.SHARED_BUDGET_BINDING }}",
  ];
  for (const at of edits.reverse()) lines.splice(at, 0, ...entries);
  return {
    source: lines.join("\n"),
    changedCommandEnvironments: 3,
    scheduleChanged: false,
    captureTriggered: false,
    remotelyApplied: false,
  };
}
