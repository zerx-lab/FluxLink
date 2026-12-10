/**
 * Pure bash command guard evaluator for FluxLink.
 * Kept outside `.omp/hooks/pre/` so OMP does not treat this library module as an extension entry.
 */

const FORBIDDEN_LINT_BYPASS_RE =
  /(?:^|[\s'"])(?:-A\s*|--allow(?:=|\s+))(?:clippy::)?(?:unsafe_code|unsafe_op_in_unsafe_fn|undocumented_unsafe_blocks|unwrap_used|expect_used|panic|panic_in_result_fn|indexing_slicing|string_slice|unreachable|todo|unimplemented|exit|let_underscore_must_use|let_underscore_future|unused_result_ok|unused_must_use|allow_attributes_without_reason)\b/;

const CAP_LINTS_RE = /(?:^|[\s'"])--cap-lints(?:=|\s+)(?:allow|warn)\b/;

const GIT_NO_VERIFY_RE =
  /^git(?:\s+-C\s+\S+)?\s+(?:commit|merge|push|rebase|cherry-pick|am|revert)\b[\s\S]*\s--no-verify(?:\s|$)/;

const GIT_BARE_FORCE_PUSH_RE =
  /^git(?:\s+-C\s+\S+)?\s+push\b(?![\s\S]*--force-with-lease\b)[\s\S]*(?:\s--force(?:\s|$)|\s-f(?:\s|$))/;

const CARGO_TEST_RE = /^cargo(?:\s+\+\S+)?\s+(?:t|test)(?:\s|$)/;

const CARGO_WORKSPACE_HEAVY_RE =
  /^cargo(?:\s+\+\S+)?\s+(?:build|b|check|c|clippy|nextest|nt|doc|d)\b[\s\S]*(?:\s--workspace(?:\s|$)|\s--all(?:\s|$))/;

/**
 * Split a shell command line into top-level command segments separated by `&&`, `||`, `;`, `|`, `&`, or `\n`,
 * ignoring separators inside single or double quotes.
 * @param {string} command
 * @returns {string[]}
 */
export function splitCommandSegments(command) {
  const segments = [];
  let current = "";
  let quote = null;
  let escaped = false;

  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    const next = command[i + 1];

    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }

    if (quote === "'") {
      if (ch === "'") quote = null;
      current += ch;
      continue;
    }

    if (quote === '"') {
      if (ch === "\\") {
        escaped = true;
        current += ch;
        continue;
      }
      if (ch === '"') quote = null;
      current += ch;
      continue;
    }

    if (ch === "\\") {
      escaped = true;
      current += ch;
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      current += ch;
      continue;
    }

    if (ch === "\n" || ch === ";") {
      if (current.trim()) segments.push(current.trim());
      current = "";
      continue;
    }

    if ((ch === "&" && next === "&") || (ch === "|" && next === "|") || (ch === "|" && next === "&")) {
      if (current.trim()) segments.push(current.trim());
      current = "";
      i += 1;
      continue;
    }

    if (ch === "|" || ch === "&") {
      if (current.trim()) segments.push(current.trim());
      current = "";
      continue;
    }

    current += ch;
  }

  if (current.trim()) segments.push(current.trim());
  return segments;
}

/**
 * Strip leading `KEY=VALUE` env assignments and benign wrappers like `env KEY=VALUE`.
 * @param {string} segment
 * @returns {string}
 */
function stripLeadingEnv(segment) {
  let rest = segment.trim();
  if (/^env\s+/.test(rest)) {
    rest = rest.replace(/^env\s+/, "").trim();
  }
  while (/^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)\s+/.test(rest)) {
    rest = rest.replace(/^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)\s+/, "").trim();
  }
  return rest;
}

/**
 * Evaluate whether a bash command violates FluxLink hard guardrails.
 * @param {string} command
 * @param {{ isSub?: boolean; name?: string }} [caller]
 * @returns {{ block: true; reason: string } | null}
 */
export function checkBashCommand(command, caller = {}) {
  const segments = splitCommandSegments(command);
  const normalizedCallerName = (caller.name ?? "").toLowerCase();

  for (const raw of segments) {
    const seg = stripLeadingEnv(raw);
    if (!seg) continue;

    if (CARGO_TEST_RE.test(seg) && !/(?:^|\s)--doc(?:\s|$)/.test(seg)) {
      return {
        block: true,
        reason:
          "FluxLink 硬门禁：禁止使用 `cargo test` / `cargo t` 运行单元或集成测试。请改用 `cargo nextest run`（例：`cargo nextest run -p <crate>`）；仅验证文档测试时允许 `cargo test --doc`。",
      };
    }

    if (CAP_LINTS_RE.test(raw) || FORBIDDEN_LINT_BYPASS_RE.test(raw)) {
      return {
        block: true,
        reason:
          "FluxLink 硬门禁：禁止使用 `-A` / `--allow` / `--cap-lints` 绕过安全、防 panic 或错误处理 lint 门禁；请修复源码根因。",
      };
    }

    if (GIT_NO_VERIFY_RE.test(seg)) {
      return {
        block: true,
        reason: "FluxLink 硬门禁：禁止使用 `--no-verify` 绕过 git hooks；请修复 hook 报错后重试。",
      };
    }

    if (GIT_BARE_FORCE_PUSH_RE.test(seg)) {
      return {
        block: true,
        reason:
          "FluxLink 硬门禁：禁止裸 `git push --force` / `-f`；确需强推非保护分支请使用 `--force-with-lease` 并经用户确认。",
      };
    }

    if (caller.isSub && normalizedCallerName !== "build-verifier" && CARGO_WORKSPACE_HEAVY_RE.test(seg)) {
      return {
        block: true,
        reason:
          "FluxLink 子代理门禁：普通子代理禁止运行 `--workspace` 级重型 Cargo 构建/检查/测试（避免并行争用 target/ 锁）。请改用 `-p <crate>` 定向检查，全仓终验由主会话或 `build-verifier` 串行执行。",
      };
    }
  }

  return null;
}
