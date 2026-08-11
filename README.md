# MCP Security Gateway Monitor

Security monitoring and policy checks for MCP-style AI tool calls. The core monitor inspects visible tool-call and tool-output JSON for prompt-injection indicators, PII leakage, shadow servers, and exfiltration patterns. It is built on the Python standard library with zero runtime dependencies for the core path.

## What This Project Does 

When AI assistants use external tools such as email, file access, or APIs, tool metadata and arguments become part of the security boundary. This project adds monitoring and optional blocking controls for visible tool-call, tool-output, and configured egress signals. It does not guarantee complete prevention, and it only controls traffic routed through the configured monitor or proxy.

**MCP Security Gateway Monitor** is designed to sit between an AI client and its tools. In the configured proxy path, tool calls can be routed through defense layers that inspect, score, block, quarantine, or send suspicious activity for review before execution.

Implemented capabilities:
- Flag prompt-injection indicators in visible tool arguments.
- Detect hidden email recipient fields in visible payloads.
- Detect exfiltration indicators such as encoded payloads, suspicious URLs, and payload-size anomalies.
- Flag unregistered MCP servers against an allowlist.
- Generate HTML/terminal reports from observed monitor decisions.

---

## Quick Start

### One-Liner Test (all platforms)

```bash
git clone https://github.com/poojakira/mcp-security-gateway-monitor.git && cd mcp-security-gateway-monitor && pip install -e ".[dev]" && python -m pytest tests/ -v
```

---

### Ubuntu / Linux / macOS

```bash
# 1. Clone the repository
git clone https://github.com/poojakira/mcp-security-gateway-monitor.git
cd mcp-security-gateway-monitor

# 2. Create a virtual environment (recommended)
python3 -m venv .venv
source .venv/bin/activate

# 3. Install the package with dev dependencies
python3 -m pip install -e ".[dev]"

# 4. Run all tests
python3 -m pytest tests/ -v

# 5. Run with coverage
python3 -m pytest tests/ --cov=mcp_monitor --cov-report=term-missing

# 6. Run the security dashboard
python3 run_dashboard.py
```

---

### Windows PowerShell

```powershell
# 1. Clone the repository
git clone https://github.com/poojakira/mcp-security-gateway-monitor.git
cd mcp-security-gateway-monitor

# 2. Create a virtual environment (recommended)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install the package with dev dependencies
python -m pip install -e ".[dev]"

# 4. Run all tests
python -m pytest tests/ -v

# 5. Run with coverage
python -m pytest tests/ --cov=mcp_monitor --cov-report=term-missing

# 6. Run the security dashboard
python run_dashboard.py
```

---

### Windows Command Prompt (cmd.exe)

```cmd
REM 1. Clone the repository
git clone https://github.com/poojakira/mcp-security-gateway-monitor.git
cd mcp-security-gateway-monitor

REM 2. Create a virtual environment (recommended)
python -m venv .venv
.venv\Scripts\activate.bat

REM 3. Install the package with dev dependencies
REM NOTE: Do NOT quote .[dev] in cmd.exe
python -m pip install -e .[dev]

REM 4. Run all tests
python -m pytest tests/ -v

REM 5. Run with coverage
python -m pytest tests/ --cov=mcp_monitor --cov-report=term-missing

REM 6. Run the security dashboard
python run_dashboard.py
```

> **Important:** On Windows cmd.exe, do NOT quote `.[dev]`. On PowerShell and bash/zsh, use `".[dev]"`.

---

## How the 10 Defense Layers Work

This project implements a defense-in-depth architecture with multiple layers. Some are core deterministic checks; others are optional or experimental and must be validated in the operator's deployment.

| Layer | Name | What It Does |
|-------|------|--------------|
| 1 | **Audit Log** | Records tool calls in a SHA-256 hash-chained log. Tampering can be detected when the chain is verified. |
| 2 | **Inline Proxy Gateway** | Intercepts configured tool calls. Applies rules, risk scoring, and blocks/quarantines suspicious calls before they execute when deployed inline. |
| 3 | **Kernel Monitor** | Watches syscall-level behavior: network connections, DNS lookups, file access, process spawning. Enforces per-server policies. |
| 4 | **Semantic Intent Analyzer** | Understands what a tool call is trying to do. Detects BCC synonyms, exfiltration patterns, encoded emails, and suspicious fields. |
| 5 | **Network Egress Policy** | Controls what destinations each server can reach. Default-deny with explicit allow rules. Blocks known-bad domains and oversized payloads. |
| 6 | **ML Threat Classifier** *(BETA)* | Experimental scikit-learn model (TF-IDF char n-grams + LogisticRegression) trained on a built-in synthetic corpus. Supplementary signal only — see the BETA note below for measured held-out performance. |
| 7 | **Rate Limiter** | Limits blast radius by enforcing recipient whitelists and per-minute rate caps. |
| 8 | **Honeypot Vault** | Plants canary tokens in tool responses. If a token appears somewhere it should not, an exfiltration path is confirmed. |
| 9 | **Docker Sandbox** | Isolates untrusted MCP servers in network-restricted containers. Internet access is limited by the configured container policy and should be verified in deployment. |
| 10 | **Network Monitor + DPI** | Experimental inspection comparing declared MCP intent against observed HTTP traffic where deployment permissions allow it. |

The first 5 layers are the core local checks. Layers 6-10 add ML, sandboxing, and network inspection that require separate deployment validation.

> **⚠️ ML Threat Classifier (Layer 6) is BETA.** Its `train()` reports a
> cross-validation accuracy (~0.98) measured on its own built-in *synthetic*
> corpus. That is a sanity figure, **not** production accuracy. The current
> repository tests assert only synthetic-fixture regression behavior; no public
> external benchmark artifact is shipped in this repo. Use Layer 6 as a
> supplementary signal behind the deterministic layers (1-5), not as a
> standalone defense.

---

## Project Structure

```
mcp-security-gateway-monitor/
├── README.md                    <- You are here
├── run_dashboard.py             <- Run this to see the security dashboard
├── pyproject.toml               <- Package config, dependencies
├── CHANGELOG.md                 <- Version history
├── RESEARCH_REPORT.md           <- Technical research background
├── src/
│   └── mcp_monitor/
│       ├── __init__.py          <- Package root
│       ├── monitor.py           <- MCPSecurityMonitor orchestrator
│       ├── detectors/
│       │   ├── prompt_injection.py   <- 12 regex patterns for jailbreak detection
│       │   ├── pii_detector.py       <- 9 PII types with redaction
│       │   ├── shadow_server.py      <- Unregistered server detection
│       │   └── exfiltration.py       <- BCC injection, payload size, base64, URLs
│       ├── audit/
│       │   ├── log.py                <- SHA-256 hash-chained audit log
│       │   └── wal.py                <- Write-ahead log for crash recovery
│       ├── advanced/
│       │   ├── manifest.py           <- Cryptographic tool manifest signing
│       │   ├── drift.py              <- Behavioral drift detection
│       │   ├── correlation.py        <- Multi-step attack correlation
│       │   ├── invariants.py         <- Declarative security policies
│       │   └── canary.py             <- Active behavioral probes
│       ├── layers/
│       │   ├── proxy.py              <- Layer 2: Inline Proxy Gateway
│       │   ├── kernel.py             <- Layer 3: Kernel Monitor
│       │   ├── semantic.py           <- Layer 4: Semantic Intent Analyzer
│       │   ├── egress.py             <- Layer 5: Network Egress Policy
│       │   └── orchestrator.py       <- FiveLayerDefense orchestrator
│       ├── dashboard/
│       │   ├── terminal.py           <- Terminal-based live dashboard
│       │   └── report.py             <- HTML report generator
│       ├── redteam/
│       │   ├── simulator.py          <- Attack simulation engine
│       │   └── payloads.py           <- Real-world attack catalog
│       └── defense10/
│           ├── ml_classifier.py      <- ML threat classifier
│           ├── rate_limiter.py       <- Rate limiting + recipient whitelist
│           ├── honeypot.py           <- Canary token vault
│           ├── sandbox.py            <- Docker sandbox isolation
│           ├── network_monitor.py    <- /proc/net/tcp + eBPF monitor
│           ├── egress_proxy.py       <- DPI egress inspection
│           └── orchestrator10.py     <- Full 10-layer orchestrator
└── tests/
    ├── test_prompt_injection.py
    ├── test_pii_detector.py
    ├── test_shadow_server.py
    ├── test_exfiltration.py
    ├── test_audit_log.py
    ├── test_advanced_*.py
    ├── test_cross_platform.py
    └── test_coverage_100.py
```

---

## Running the Dashboard

```bash
python run_dashboard.py
```

This script:
1. Sets up a 5-layer defense with InlineProxyGateway, KernelMonitor, SemanticIntentAnalyzer, and NetworkEgressPolicy
2. Runs the bundled red-team attack catalog
3. Prints a color-coded terminal report showing each attack and whether it was blocked
4. Saves an interactive HTML dashboard to `security_dashboard.html`
5. Opens the dashboard in your default browser

---

## Example Output

```python
from mcp_monitor.layers import (
    InlineProxyGateway, KernelMonitor,
    SemanticIntentAnalyzer, NetworkEgressPolicy, FiveLayerDefense,
)
from mcp_monitor.redteam import AttackSimulator
from mcp_monitor.dashboard import TerminalDashboard

proxy = InlineProxyGateway()
kernel = KernelMonitor()
semantic = SemanticIntentAnalyzer()
egress = NetworkEgressPolicy(default_deny=True)

defense = FiveLayerDefense(proxy=proxy, kernel=kernel, semantic=semantic, egress=egress)
simulator = AttackSimulator(defense)
report = simulator.run_full_catalog()

print(f"Detection Rate: {report.detection_rate:.1f}%")
print(f"Blocked: {report.blocked}/{report.total_attacks}")
```

---

## Troubleshooting

| Problem | Cause | Solution |
|---------|-------|----------|
| `ModuleNotFoundError: No module named 'mcp_monitor'` | Package not installed | Run `pip install -e ".[dev]"` from the project root |
| `No module named 'pytest'` | Dev dependencies missing | Run `pip install -e ".[dev]"` (includes pytest) |
| `ERROR: .[dev] is not a valid requirement` | Using cmd.exe with quotes | Remove quotes: `pip install -e .[dev]` |
| `python3: command not found` (Windows) | Windows uses `python` not `python3` | Use `python` instead of `python3` |
| `Permission denied` on Linux/macOS | Need write access to install | Use a virtual environment: `python3 -m venv .venv && source .venv/bin/activate` |
| `SyntaxError` on Python 3.9 or older | Project requires Python 3.10+ | Upgrade Python to 3.10 or later |
| `ImportError: cannot import name 'MLThreatClassifier'` | scikit-learn not installed | Run `pip install -e ".[ml]"` for ML features |
| Tests show `0% coverage` | Running pytest from wrong directory | Make sure you are in the project root directory |
| `webbrowser.open` does nothing | No GUI browser in headless environment | Open `security_dashboard.html` manually in a browser |
| HTML dashboard is blank | Script did not finish | Check terminal output for errors; re-run `python run_dashboard.py` |

---

## Test Results

```
Current local validation snapshot (Windows, Python 3.12.9, 2026-07-14):
472 tests passed | 0 pytest warnings | 23.66s runtime with `-W error`
472 tests passed | 82% total coverage | 43.64s runtime with coverage

Docker image build validated locally with `docker build -t mcp-monitor:ci .`.
```

---

## Zero Runtime Dependencies

The core monitor and all 5 defense layers use only the Python standard library:

```toml
[project]
dependencies = []  # Zero runtime deps
```

Optional extras for advanced features:
- `pip install -e ".[dev]"` -- pytest, coverage, PyYAML, and scikit-learn for local validation
- `pip install -e ".[ml]"` -- scikit-learn for the ML classifier (Layer 6)
- `pip install -e ".[dpi]"` -- mitmproxy for deep packet inspection (Layer 10)

---

## License

MIT
