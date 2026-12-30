import { test } from "node:test";
import assert from "node:assert/strict";
import { isExplanation } from "../src/lib.ts";

test("validates explanation responses", () => {
  const ok = Object.fromEntries(["meaning", "danger", "impact", "practice", "location", "original", "suggestion"].map(k => [k, ""]));
  assert.equal(isExplanation(ok), true);
  assert.equal(isExplanation({ detail: "error" }), false);
});
