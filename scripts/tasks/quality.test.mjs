import { test } from "node:test";
import assert from "node:assert/strict";
import { quality } from "./quality.mjs";

test("benchmark runs both variadic recipes independently and stops on failure", async () => {
  const calls = [];
  const ctx = {
    taskRoot: ".",
    run(command, args) {
      calls.push([command, ...args]);
    },
  };
  await quality(ctx, "benchmark");
  assert.deepEqual(calls, [
    ["just", "ci", "benchmark-metadata"],
    ["just", "ci", "benchmark"],
  ]);
  calls.length = 0;
  ctx.run = (command, args) => {
    calls.push([command, ...args]);
    throw new Error("metadata failed");
  };
  await assert.rejects(quality(ctx, "benchmark"), /metadata failed/);
  assert.equal(calls.length, 1);
});
