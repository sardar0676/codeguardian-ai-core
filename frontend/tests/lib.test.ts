import { test } from "node:test";
import assert from "node:assert/strict";
import { fileError, isScan, totals } from "../src/lib.ts";

test("file validation", () => {
  assert.equal(fileError("a.py", 10), null);
  assert.ok(fileError("a.exe", 10));
  assert.ok(fileError("a.zip", 6_000_000));
});
test("severity totals", () => {
  const s = { id: 1, name: "a", created: "", score: 1, files: 1, counts: { high: 2 } };
  assert.equal(totals([s, s]).high, 4);
});
test("rejects invalid scan", () => assert.equal(isScan({ id: 1 }), false));
