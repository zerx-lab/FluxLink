import assert from "node:assert/strict";
import test from "node:test";
import { checkBashCommand, splitCommandSegments } from "./guard-check.mjs";

test("blocks cargo test and cargo t unless --doc is specified", () => {
  assert.ok(checkBashCommand("cargo test")?.block);
  assert.ok(checkBashCommand("cargo test -p fluxlink-proto")?.block);
  assert.ok(checkBashCommand("cargo t --lib")?.block);
  assert.ok(checkBashCommand("RUST_LOG=debug cargo test -p fluxlink-sock")?.block);
  assert.ok(checkBashCommand("cargo fmt --check && cargo test -p fluxlink-path")?.block);
  assert.ok(checkBashCommand("cargo +nightly test -p fluxlink-proto")?.block);

  assert.equal(checkBashCommand("cargo nextest run -p fluxlink-proto"), null);
  assert.equal(checkBashCommand("cargo nextest run --workspace"), null);
  assert.equal(checkBashCommand("cargo test --doc -p fluxlink-proto"), null);
  assert.equal(checkBashCommand("cargo test --doc"), null);
  assert.equal(checkBashCommand('echo "do not use cargo test"'), null);
});

test("blocks lint bypass flags and --cap-lints", () => {
  assert.ok(checkBashCommand("cargo clippy -- -A clippy::unwrap_used")?.block);
  assert.ok(checkBashCommand("cargo clippy -- --allow unsafe_code")?.block);
  assert.ok(checkBashCommand("cargo clippy -- --allow=clippy::indexing_slicing")?.block);
  assert.ok(checkBashCommand("RUSTFLAGS='--cap-lints allow' cargo check")?.block);
  assert.ok(checkBashCommand("cargo rustc -- --cap-lints=warn")?.block);

  assert.equal(checkBashCommand("cargo clippy --workspace --all-targets -- -D warnings"), null);
});

test("blocks git --no-verify and bare force push", () => {
  assert.ok(checkBashCommand("git commit -m 'msg' --no-verify")?.block);
  assert.ok(checkBashCommand("git push --no-verify origin main")?.block);
  assert.ok(checkBashCommand("git push --force origin feature")?.block);
  assert.ok(checkBashCommand("git push -f origin feature")?.block);

  assert.equal(checkBashCommand("git push --force-with-lease origin feature"), null);
  assert.equal(checkBashCommand("git commit -m 'chore: init'"), null);
});

test("restricts heavy --workspace cargo commands for non-verifier subagents", () => {
  const subWorker = { isSub: true, name: "task" };
  const verifier = { isSub: true, name: "build-verifier" };
  const main = { isSub: false, name: "main" };

  assert.ok(checkBashCommand("cargo clippy --workspace --all-targets -- -D warnings", subWorker)?.block);
  assert.ok(checkBashCommand("cargo nextest run --workspace", subWorker)?.block);
  assert.equal(checkBashCommand("cargo nextest run -p fluxlink-proto", subWorker), null);
  assert.equal(checkBashCommand("cargo clippy -p fluxlink-proto --all-targets -- -D warnings", subWorker), null);

  assert.equal(checkBashCommand("cargo clippy --workspace --all-targets -- -D warnings", verifier), null);
  assert.equal(checkBashCommand("cargo nextest run --workspace", main), null);
});

test("splitCommandSegments preserves quoted separators", () => {
  assert.deepEqual(splitCommandSegments('echo "a && b" && cargo nextest run -p proto'), [
    'echo "a && b"',
    "cargo nextest run -p proto",
  ]);
});
