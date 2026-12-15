/**
 * Standard `@aesoteric/cli` process exit codes:
 * - 0: Success (and no `--fail-on` threshold breached)
 * - 1: Runtime, argument, authorization, or configuration error
 * - 2: `--fail-on <severity>` threshold breached
 * - 130: Interrupted by SIGINT / SIGTERM
 */

export const EXIT_OK = 0;
export const EXIT_ERROR = 1;
export const EXIT_FAIL_ON = 2;
export const EXIT_SIGINT = 130;
