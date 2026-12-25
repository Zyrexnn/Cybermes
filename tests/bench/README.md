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
