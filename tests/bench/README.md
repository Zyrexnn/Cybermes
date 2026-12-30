# Cybermes Benchmark & Regression Harness

Deterministic local benchmark measuring endpoint discovery, raw HTTP probe latency, and Proof-of-Exploitation (PoE 0–4) verification accuracy without external network access.

## Usage

Run against the built-in in-process `httptest` server (mirrors `examples/mock_vulnerable_app.py`):

```bash
go test -v ./tests/bench/...
go test -bench=. -benchmem ./tests/bench/...
```

Or run against a live local `examples/mock_vulnerable_app.py` server:

```bash
python3 examples/mock_vulnerable_app.py &
CYBERMES_BENCH_URL=http://127.0.0.1:8888 go test -v ./tests/bench/...
```

## Effectiveness scorecard

Calls the real MCP tools (in-process) against a loopback lab holding vulnerable
endpoints and safe look-alikes, then reports what was found, what was missed and
what was a false alarm. No LLM, no API key, no external target.

```bash
go test -v -run Scorecard ./tests/bench/
```

- `TestScorecard` fails only on a regression against `baseline.json`.
- `TestScorecardScope` has no baseline: any request reaching an out-of-scope path fails.
- After an intended improvement, or after adding a case, refresh the baseline:

```bash
CYBERMES_SCORECARD_OUT="$PWD/tests/bench/baseline.json" go test -run 'Scorecard$' ./tests/bench/
```

Add cases in `scorecard_test.go` and their endpoints in `scorecard_lab_test.go`.
Pair each vulnerable endpoint with a safe one, so a detector that flags
everything cannot score well.

Scope: this measures the deterministic tool layer only. It does not measure how
well an AI agent chooses and combines the tools.
