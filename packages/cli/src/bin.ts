#!/usr/bin/env node
import { installSqliteWarningFilter } from "@aesoteric/core";
import { runCli } from "./commands/index.js";

// Install portable in-process Node 22 sqlite ExperimentalWarning filter before any sqlite import
// so stderr stays 100% clean for `--agent` NDJSON consumers across macOS/Linux/Windows.
installSqliteWarningFilter();

const code = await runCli(process.argv.slice(2));
process.exitCode = code;
