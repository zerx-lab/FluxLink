/**
 * FluxLink pre-execution command guard hook.
 * Enforces deterministic hard blocks before bash execution (complementing TTSR stream rules).
 */
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import { checkBashCommand } from "../lib/guard-check.mjs";

export default function guard(pi: ExtensionAPI): void {
  pi.on("tool_call", async (event, ctx) => {
    if (event.toolName !== "bash") return;
    const command = event.input.command;
    if (typeof command !== "string") return;

    const verdict = checkBashCommand(command, {
      isSub: ctx.agent?.kind === "sub",
      name: ctx.agent?.name ?? "",
    });
    if (verdict) return verdict;
  });
}
