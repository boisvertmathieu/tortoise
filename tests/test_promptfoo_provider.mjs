import test from "node:test";
import assert from "node:assert/strict";
import CopilotCliProvider from "../evals/providers/copilot-cli-provider.mjs";

test("CopilotCliProvider exposes id and returns mock response cleanly", async () => {
  const provider = new CopilotCliProvider({
    id: "copilot-test-id",
    config: {
      model: "gpt-4.1",
      mockResponse: "## Root Cause Diagnosis\n- Synthetic mock output",
    },
  });

  assert.equal(provider.id(), "copilot-test-id");
  const result = await provider.callApi("Analyze synthetic scenario");
  assert.equal(result.output, "## Root Cause Diagnosis\n- Synthetic mock output");
  assert.equal(result.metadata.mode, "mock");
});

test("CopilotCliProvider returns structured error when copilot binary is unavailable", async () => {
  const provider = new CopilotCliProvider({
    config: {
      copilotBin: "nonexistent-copilot-binary-xyz",
      timeoutMs: 5000,
    },
  });

  const result = await provider.callApi("Synthetic prompt");
  assert.ok(result.error, "Expected structured error field");
  assert.match(result.error, /Copilot CLI execution failed/);
});
