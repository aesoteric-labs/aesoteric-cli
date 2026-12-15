#!/usr/bin/env node
import { installSqliteWarningFilter } from "@aesoteric/core";
import {
  loadActionRuntimeContextFromEnv,
  parseActionInputsFromEnv,
  runAesotericAction,
} from "./runner.js";
import {
  collectRuntimeSecrets,
  escapeWorkflowCommandData,
  redactActionSecrets,
} from "./security.js";

installSqliteWarningFilter();

async function main(): Promise<void> {
  const controller = new AbortController();
  const onSignal = (sig: NodeJS.Signals) => {
    controller.abort(new Error(`Interrupted by ${sig}`));
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  const rawSecrets = collectRuntimeSecrets(undefined, process.env);

  try {
    const inputs = parseActionInputsFromEnv(process.env);
    const ctx = loadActionRuntimeContextFromEnv(process.env);
    const result = await runAesotericAction({
      ctx,
      inputs,
      abortSignal: controller.signal,
    });
    process.exitCode = result.exitCode;
  } catch (err) {
    const redacted = redactActionSecrets(
      err instanceof Error ? err.message : String(err),
      rawSecrets,
    );
    const escaped = escapeWorkflowCommandData(redacted);
    process.stderr.write(`::error::Aesoteric Action failed: ${escaped}\n`);
    process.exitCode = 1;
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
  }
}

void main();
