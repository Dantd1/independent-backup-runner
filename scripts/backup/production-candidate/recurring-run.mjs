import { open, readFile } from "node:fs/promises";
import process from "node:process";
import { Buffer } from "node:buffer";
import { createCoordinatorClient } from "./coordinator-client.mjs";
import { runRecurringProductionCapture } from "./recurring-executor.mjs";
import { productionRecurringReadiness } from "./recurring-readiness.mjs";
import { consumerOperationId } from "./consumer-cutover.mjs";
import { productionContract } from "./policy.mjs";
let client, key, receipt;
try {
  const [mode = "plan", file, receiptFile] = process.argv.slice(2);
  if (mode === "plan") {
    console.log(JSON.stringify(productionRecurringReadiness({})));
  } else {
    if (
      mode !== "capture" ||
      process.env.PRODUCTION_RECURRING_ENABLED !== "true" || !file ||
      !receiptFile
    ) throw Error();
    receipt = await open(receiptFile, "wx", 0o600);
    await receipt.writeFile(
      JSON.stringify({ status: "leased_capture_started" }) + "\n",
    );
    await receipt.sync();
    const { config, execution, syntheticConfiguration } = JSON.parse(
      await readFile(file, "utf8"),
    );
    if (
      syntheticConfiguration ||
      process.env.COORDINATOR_URL !== config.observed.leaseAuthorityOrigin
    ) throw Error();
    key = Buffer.from(process.env.COORDINATOR_RUNNER_KEY || "");
    client = createCoordinatorClient({ url: process.env.COORDINATOR_URL, key });
    key.fill(0);
    const result = await runRecurringProductionCapture(config, {
      execution,
      coordinator: client,
      env: process.env,
      operationId: process.env.SHARED_BUDGET_MODE === "ledger"
        ? consumerOperationId("production", "capture", {
          repository: productionContract(config.anchors).production.repository,
        }, process.env)
        : undefined,
    });
    await receipt.writeFile(
      JSON.stringify({
        status: result.status,
        operationId: result.operationId,
        health: result.health,
        scheduleEnabled: false,
      }) + "\n",
    );
    await receipt.sync();
    console.log(
      JSON.stringify({
        status: result.status,
        operationId: result.operationId,
        scheduleEnabled: false,
        fullServiceRpoRtoCertified: false,
      }),
    );
  }
} catch (error) {
  if (receipt) {
    await receipt.writeFile(
      JSON.stringify({
        status: "leased_capture_failed",
        code: /^[a-z_]{1,100}$/.test(error.safeCode || "")
          ? error.safeCode
          : "details_suppressed",
      }) + "\n",
    );
    await receipt.sync();
  }
  console.log(
    JSON.stringify({
      status: "recurring_capture_blocked",
      code: /^[a-z_]{1,100}$/.test(error.safeCode || "")
        ? error.safeCode
        : "recurring_input_or_enablement_required",
    }),
  );
  process.exitCode = 1;
} finally {
  key?.fill(0);
  client?.close();
  await receipt?.close();
}
