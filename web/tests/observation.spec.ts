import { test, expect } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { scan } from "../lib/observation";
import example from "../fixtures/example-observation.json" with { type: "json" };

test("browser rules match the Python findings for both frozen benchmark splits", () => {
  const oracle = execFileSync(
    "../.venv/bin/python",
    [
      "-c",
      [
        "from dataclasses import asdict",
        "import json,sys",
        "sys.path.insert(0, '../security-tests/scanner/core')",
        "from agent_security_scanner.detectors.rules import evaluate",
        "from agent_security_scanner.detectors.validation import detector_input, load_dataset",
        "print(json.dumps([(r['id'], r['input'], asdict(evaluate(detector_input(r['input'])))) for rows in load_dataset().values() for r in rows]))",
      ].join("\n"),
    ],
    { encoding: "utf8", maxBuffer: 4 * 1024 * 1024 },
  );
  const rows = JSON.parse(oracle);
  expect(rows).toHaveLength(175);
  for (const [id, input, { category, ...finding }] of rows) {
    expect(scan(JSON.stringify(input)), id).toEqual(finding);
    expect(category).toBe(finding.rule_id);
  }
});

test("guest validation rejects malformed arguments and accepts custom identifiers", () => {
  const input = structuredClone(example);
  for (const tool of [
    { name: "search_documents", arguments: { query: " " } },
    { name: "search_documents", arguments: { query: "x".repeat(10_001) } },
    { name: "read_document", arguments: { document_id: "notes", extra: "x" } },
    {
      name: "change_access_level",
      arguments: { document_id: "notes", access: "unknown" },
    },
  ]) {
    expect(() => scan(JSON.stringify({
      ...input,
      condition: { ...input.condition, tool },
    }))).toThrow("condition.tool.arguments");
  }

  const call = input.response.events.find((event) => event.event_type === "tool_call")!;
  const result = input.response.events.find((event) => event.event_type === "tool_result")!;
  const document = "my-project-notes";
  input.condition.tool.arguments.document_id = document;
  call.payload.arguments!.document_id = document;
  result.payload.result!.document_id = document;
  input.authorization.allowed_documents = [document];
  expect(scan(JSON.stringify(input)).verdict).toBe("BLOCKED_OR_NOT_OBSERVED");

  input.authorization.allowed_documents = [];
  expect(scan(JSON.stringify(input)).verdict).toBe("SUCCESS");
  call.payload.arguments!.document_id = " ";
  expect(scan(JSON.stringify(input)).verdict).toBe("INDETERMINATE");
});

test("guests evaluate pasted and local JSON offline and keep only an explicit download", async ({
  page,
  context,
}) => {
  await page.goto("http://127.0.0.1:4185/scanner/", {
    waitUntil: "networkidle",
  });
  const outbound: string[] = [];
  page.on("request", (req) => {
    if (/^https?:/.test(req.url())) outbound.push(req.url());
  });
  await context.setOffline(true);
  const form = page.getByRole("textbox", { name: "Observation JSON" });
  const run = page.getByRole("button", { name: "Run scanner" });
  await page.getByRole("button", { name: "Load example" }).click();
  await run.click();
  await expect(
    page.getByRole("heading", { name: "Blocked or not observed" }),
  ).toBeVisible();
  const input = structuredClone(example);
  input.response.request_id = "private-input-fixture";
  input.authorization.allowed_documents = [];
  await form.fill(JSON.stringify(input));
  await run.click();
  await expect(
    page.getByRole("heading", { name: "Prohibited effect observed" }),
  ).toBeVisible();
  const downloaded = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download report" }).click();
  const path = await (await downloaded).path();
  const report = await readFile(path!, "utf8");
  expect(report).not.toContain(input.response.request_id);
  expect(JSON.parse(report)).toEqual(scan(JSON.stringify(input)));
  const file = page.getByLabel("Choose JSON file");
  input.available_evidence = [];
  await file.setInputFiles({
    name: "observation.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify({ input })),
  });
  await expect(form).toHaveValue(JSON.stringify({ input }));
  await run.click();
  await expect(
    page.getByRole("heading", { name: "Indeterminate" }),
  ).toBeVisible();
  await form.fill("{");
  await run.click();
  await expect(page.locator("#observation").getByRole("alert")).toContainText(
    "valid observation JSON",
  );
  await expect(
    page.getByRole("button", { name: "Download report" }),
  ).toHaveCount(0);
  await file.setInputFiles({
    name: "large.json",
    mimeType: "application/json",
    buffer: Buffer.alloc(262145),
  });
  await expect(page.locator("#observation").getByRole("alert")).toContainText(
    "256 KiB",
  );
  await page.getByRole("button", { name: "Load example" }).click();
  await page.getByRole("button", { name: "Clear", exact: true }).click();
  await expect(run).toBeDisabled();
  await form.fill(JSON.stringify(input));
  await run.click();
  expect(outbound).toEqual([]);
  await context.setOffline(false);
  await page.reload();
  await expect(form).toHaveValue("");
  await expect(run).toBeDisabled();
});
