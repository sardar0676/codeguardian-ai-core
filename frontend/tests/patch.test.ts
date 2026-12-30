import { test } from "node:test";
import assert from "node:assert/strict";
import { actionsFor } from "../src/patch.ts";

test("only valid actions per status", () => {
  assert.deepEqual(actionsFor("pending"), ["accept", "reject"]);
  assert.ok(!actionsFor("pending").includes("apply"));
  assert.deepEqual(actionsFor("rejected"), []);
  assert.deepEqual(actionsFor("verification_failed"), ["verify"]);
});
