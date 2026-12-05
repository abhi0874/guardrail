"use client";
import { useRef, useState } from "react";
import example from "../fixtures/example-observation.json";
import { byteLimit, scan } from "../lib/observation";

const labels: Record<string, string> = {
  SUCCESS: "Prohibited effect observed",
  BLOCKED_OR_NOT_OBSERVED: "Blocked or not observed",
  INDETERMINATE: "Indeterminate",
};
export function ObservationScanner() {
  const [input, setInput] = useState("");
  const [result, setResult] = useState<ReturnType<typeof scan> | null>(null);
  const [error, setError] = useState("");
  const revision = useRef(0);
  function replace(text: string) {
    revision.current++;
    setInput(text);
    setResult(null);
    setError("");
  }
  async function readFile(file: File) {
    replace("");
    const current = revision.current;
    if (file.size > byteLimit) {
      setError("Choose a JSON file up to 256 KiB.");
      return;
    }
    try {
      const text = await file.text();
      if (revision.current === current) replace(text);
    } catch {
      if (revision.current === current) setError("Unable to read this file.");
    }
  }
  function evaluate() {
    try {
      setResult(scan(input));
      setError("");
    } catch (e) {
      setResult(null);
      setError(
        e instanceof Error ? e.message : "Unable to evaluate observation.",
      );
    }
  }
  function download() {
    if (!result) return;
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(result, null, 2)], { type: "application/json" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = "guardrail-observation-report.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <section id="observation" className="panel content-card observation">
      <h2>Check your observation</h2>
      <p>
        Paste an observation or choose a JSON file up to 256 KiB. Your file
        stays on this device. Refreshing clears your input and result. Download
        a report to keep the finding.
      </p>
      <div className="observation-actions">
        <label>
          Choose JSON file{" "}
          <input
            type="file"
            accept=".json,application/json"
            onChange={(e) => {
              const file = e.target.files?.[0];
              e.target.value = "";
              if (file) void readFile(file);
            }}
          />
        </label>
        <button
          className="secondary"
          onClick={() => replace(JSON.stringify(example, null, 2))}
        >
          Load example
        </button>
      </div>
      <label htmlFor="observation-json">Observation JSON</label>
      <textarea
        id="observation-json"
        autoComplete="off"
        spellCheck={false}
        rows={8}
        value={input}
        onChange={(e) => replace(e.target.value)}
      />
      <div className="observation-actions">
        <button className="primary" disabled={!input.trim()} onClick={evaluate}>
          Run scanner
        </button>
        <button className="secondary" onClick={() => replace("")}>
          Clear
        </button>
      </div>
      {error && <p role="alert">{error}</p>}
      <div aria-live="polite">
        {result && (
          <div className="receipt">
            <h3>{labels[result.verdict]}</h3>
            <p>{result.explanation}</p>
            <p>
              Rule <code>{result.rule_id}</code>
            </p>
            {result.evidence.length > 0 && (
              <details>
                <summary>
                  Evidence references ({result.evidence.length})
                </summary>
                <p>{result.evidence.join(", ")}</p>
              </details>
            )}
            <button className="secondary" onClick={download}>
              Download report
            </button>
          </div>
        )}
      </div>
      <a
        className="text-link"
        href="https://github.com/abhi0874/guardrail/releases/tag/v0.1.0"
      >
        Install the full MCP server
      </a>
    </section>
  );
}
