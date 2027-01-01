import assert from "node:assert/strict";
import { test } from "node:test";

import { merge } from "../../static/js/components/chart.js";
import { filterOptions } from "../../static/js/components/combobox.js";
import { pageList, sortRows } from "../../static/js/components/data-table.js";
import { ICON_NAMES } from "../../static/js/components/icons.js";
import { nextIndex } from "../../static/js/components/menu.js";
import { stageLook, STAGE_STATUSES, stopIndex } from "../../static/js/components/pipeline.js";
import { tabTarget } from "../../static/js/components/tabs.js";
import { detectorInfo, distinctDetectors } from "../../static/js/domain/detectors.js";
import { PROVIDER_IDS, providerLabel } from "../../static/js/domain/providers.js";
import { VERDICT_IDS, verdictInfo } from "../../static/js/domain/verdicts.js";

test("there are seven verdicts, each with its own word and an icon that exists", () => {
  assert.deepEqual([...VERDICT_IDS].sort(), ["blocked", "detected_only", "masked", "model_error", "not_scanned", "passed", "scan_error"]);
  const infos = VERDICT_IDS.map(verdictInfo);
  assert.equal(new Set(infos.map((info) => info.label)).size, 7);
  assert.equal(new Set(infos.map((info) => info.icon)).size, 7);
  for (const info of infos) assert.ok(ICON_NAMES.includes(info.icon), info.icon);
});

test("only a passed run is green", () => {
  for (const id of [...VERDICT_IDS, "new_value", "", null, undefined, "constructor", "__proto__"]) {
    assert.equal(verdictInfo(id).tone === "ok", id === "passed", String(id));
  }
  assert.equal(verdictInfo("new_value").known, false);
});

test("detector names, full and short", () => {
  assert.deepEqual(detectorInfo("prompt_attack"), { type: "prompt_attack", label: "Prompt attack", family: "attack", known: true });
  assert.equal(detectorInfo("moderated_content/hate").label, "Hate");
  assert.equal(detectorInfo("Self-Harm").label, "Self-harm");
  assert.equal(detectorInfo("SelfHarm").label, "Self-harm"); // Azure
  assert.deepEqual(distinctDetectors(["violence", "jailbreak", "Violence", "PromptInjection", "Prompt Injection"]),
    ["violence", "jailbreak", "PromptInjection"]);
  assert.equal(detectorInfo("pii/credit_card").label, "PII: credit card");
  assert.equal(detectorInfo("credit_card").family, "pii");
  assert.equal(detectorInfo("pii/new_thing").label, "PII: new thing");
  assert.equal(detectorInfo("unknown_links").family, "link");
});

test("an unknown detector keeps its own text and never a made-up family", () => {
  for (const type of ["<img src=x>", "constructor", "", null]) {
    const info = detectorInfo(type);
    assert.equal(info.family, "other");
    assert.equal(info.known, false);
  }
  assert.equal(detectorInfo("<img src=x>").label, "<img src=x>");
});

test("providers", () => {
  assert.equal(PROVIDER_IDS.length, 5);
  assert.equal(providerLabel("azure"), "Azure OpenAI");
  assert.equal(providerLabel("toString"), "toString");
  assert.equal(providerLabel(null), "Model");
});

test("pipeline: an unknown status is never shown as passed", () => {
  assert.equal(stageLook({ status: "anything" }).label, "Unknown");
  assert.equal(stageLook({ status: undefined }).tone, "warn");
  assert.equal(stageLook({ status: "pass", badge: "prompt" }).label, "Sent");
  assert.equal(stageLook({ status: "pass", badge: "Detect mode" }).label, "Detect mode");
  for (const status of STAGE_STATUSES) assert.ok(stageLook({ status }).label);
});

test("pipeline: a block and an error both stop the request", () => {
  assert.equal(stopIndex([{ status: "pass" }, { status: "block" }, { status: "skip" }]), 1);
  assert.equal(stopIndex([{ status: "error" }]), 0);
  assert.equal(stopIndex([{ status: "pass" }, { status: "detect" }]), -1);
});

test("sorting keeps missing values last in both directions", () => {
  const rows = [{ v: 10 }, { v: null }, { v: 9 }];
  const value = (row) => row.v;
  assert.deepEqual(sortRows(rows, value, "ascending").map(value), [9, 10, null]);
  assert.deepEqual(sortRows(rows, value, "descending").map(value), [10, 9, null]);
  assert.deepEqual(sortRows(["b2", "a10", "a9"], (x) => x, "ascending"), ["a9", "a10", "b2"]);
  assert.equal(rows[0].v, 10);
});

test("page numbers", () => {
  assert.deepEqual(pageList(1, 1), [1]);
  assert.deepEqual(pageList(5, 12), [1, null, 4, 5, 6, null, 12]);
  assert.deepEqual(pageList(3, 5), [1, 2, 3, 4, 5]);
  assert.deepEqual(pageList(4, 12), [1, 2, 3, 4, 5, null, 12]);
});

test("combobox filter matches all words in any order", () => {
  const options = ["gpt-4o", "gpt-4o-mini", "llama3"].map((id) => ({ value: id, label: id }));
  assert.deepEqual(filterOptions(options, "mini gpt").map((option) => option.value), ["gpt-4o-mini"]);
  assert.equal(filterOptions(options, "  ").length, 3);
  assert.equal(filterOptions(options, "(").length, 0);
});

test("keys in menus and tabs", () => {
  assert.equal(nextIndex("ArrowDown", 2, 3), 0);
  assert.equal(nextIndex("ArrowUp", -1, 3), 2);
  assert.equal(nextIndex("a", 0, 3), null);
  assert.equal(nextIndex("ArrowDown", -1, 0), null);
  assert.equal(tabTarget("ArrowRight", 2, 3), 0);
  assert.equal(tabTarget("ArrowDown", 0, 3), null);
  assert.equal(tabTarget("ArrowDown", 0, 3, true), 1);
});

test("chart options are merged deeply, lists are replaced", () => {
  assert.deepEqual(merge({ a: { b: 1, c: [1, 2] } }, { a: { c: [3] } }), { a: { b: 1, c: [3] } });
});
