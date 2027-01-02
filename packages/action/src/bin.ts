#!/usr/bin/env node
import { ReviewAbortedError, installSqliteWarningFilter } from "@aesoteric/core";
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
  const startedAt = Date.now();
  const controller = new AbortController();
  const rawSecrets = collectRuntimeSecrets(undefined, process.env);

  const onSignal = (sig: NodeJS.Signals) => {
    const elapsedSec = ((Date.now() - startedAt) / 1000).toFixed(1);
    const msg = redactActionSecrets(
      `[${new Date().toISOString()}] [aesoteric-action] Received ${sig} after ${elapsedSec}s — aborting active run cleanly...\n`,
      rawSecrets,
    );
    process.stderr.write(msg);
    controller.abort(new Error(`Interrupted by ${sig}`));
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  try {
    const inputs = parseActionInputsFromEnv(process.env);
    const ctx = loadActionRuntimeContextFromEnv(process.env);
    const result = await runAesotericAction({
      ctx,
      inputs,
      abortSignal: controller.signal,
    });
    if (result.exitCode === 1 && result.summary) {
      const redactedSummary = redactActionSecrets(result.summary, rawSecrets);
      process.stderr.write(`::error::${escapeWorkflowCommandData(redactedSummary)}\n`);
    }
    process.exitCode = result.exitCode;
  } catch (err) {
    const elapsedSec = ((Date.now() - startedAt) / 1000).toFixed(1);
    const redacted = redactActionSecrets(
      err instanceof Error ? err.message : String(err),
      rawSecrets,
    );
    const escaped = escapeWorkflowCommandData(redacted);
    if (err instanceof ReviewAbortedError || controller.signal.aborted) {
      process.stderr.write(
        `[${new Date().toISOString()}] [aesoteric-action] Aborted after ${elapsedSec}s: ${redacted}\n`,
      );
      process.stderr.write(`::warning::Aesoteric Action interrupted after ${elapsedSec}s: ${escaped}\n`);
      process.exitCode = 130;
    } else {
      process.stderr.write(`::error::Aesoteric Action failed: ${escaped}\n`);
      process.exitCode = 1;
    }
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
  }
}

void main();
