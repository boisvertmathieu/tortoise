/**
 * Custom Promptfoo Provider backed exclusively by local GitHub Copilot CLI (`copilot -p ... -s`).
 *
 * Designed for enterprise environments where:
 * - GitHub Copilot is the sole authorized LLM provider (no third-party API keys).
 * - MCP servers are disabled.
 * - Evaluations run locally on 100% synthetic scenarios before opening a Draft PR.
 */

import { execFile } from "node:child_process";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export default class CopilotCliProvider {
  constructor(options = {}) {
    this.providerId = options.id || "copilot-cli-local";
    this.config = options.config || {};
  }

  id() {
    return this.providerId;
  }

  async callApi(prompt, context = {}) {
    // Optional deterministic mock mode for CI smoke-testing without spending Copilot credits
    if (typeof this.config.mockResponse === "string") {
      return {
        output: this.config.mockResponse,
        metadata: { mode: "mock", model: this.config.model || "mock" },
      };
    }

    const copilotBin = this.config.copilotBin || "copilot";
    const model = this.config.model || process.env.COPILOT_MODEL || "";
    const timeoutMs = Number(this.config.timeoutMs || 120000);
    const skillPath = this.config.skillFile || context?.vars?.skillFile || "";

    let fullPrompt = String(prompt);
    if (skillPath) {
      fullPrompt =
        `Follow the instructions defined in @${skillPath} strictly. ` +
        "Do not run shell commands or modify files. Answer the task below directly:\n\n" +
        fullPrompt;
    } else {
      fullPrompt =
        "Do not run shell commands or modify files. Answer the prompt below directly:\n\n" +
        fullPrompt;
    }

    const env = { ...process.env };
    if (model) {
      env.COPILOT_MODEL = model;
    }

    let tempDir = null;
    try {
      let args;
      if (fullPrompt.length > 6000) {
        tempDir = await mkdtemp(join(tmpdir(), "tortoise-pf-"));
        const promptFile = join(tempDir, "eval-prompt.md");
        await writeFile(promptFile, fullPrompt, "utf8");
        const posixPath = promptFile.replace(/\\/g, "/");
        args = [
          "-p",
          `Read and answer @${posixPath}. Do not run shell commands or edit files.`,
          "-s",
        ];
      } else {
        args = ["-p", fullPrompt, "-s"];
      }

      const { stdout, stderr } = await execFileAsync(copilotBin, args, {
        env,
        timeout: timeoutMs,
        maxBuffer: 4 * 1024 * 1024,
        windowsHide: true,
      });

      const output = (stdout || "").trim();
      if (!output) {
        return {
          error: `Copilot CLI returned empty output. stderr=${(stderr || "").trim()}`,
        };
      }
      return {
        output,
        metadata: { model: model || "copilot-default" },
      };
    } catch (err) {
      return {
        error: `Copilot CLI execution failed: ${err?.message || String(err)}`,
      };
    } finally {
      if (tempDir) {
        await rm(tempDir, { recursive: true, force: true }).catch(() => {});
      }
    }
  }
}
