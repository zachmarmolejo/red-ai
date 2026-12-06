# red-ai

LLM-powered red team automation: AI agents for recon synthesis, attack path generation, and operational decision support.

> **Legal Notice**: This tool is intended for authorized security testing only. Always obtain written permission before testing any systems you do not own. Unauthorized access to computer systems is illegal. The authors assume no liability for misuse.

## What This Is

red-ai is a framework that uses LLM agents (Claude, GPT-4) to assist with red team operations. Instead of running tools manually and correlating results by hand, red-ai agents:

- **Synthesize reconnaissance data** from multiple tools into actionable intelligence
- **Generate prioritized attack paths** mapped to MITRE ATT&CK techniques
- **Analyze vulnerabilities** by correlating scan results with CVE data
- **Produce professional reports** suitable for stakeholders

The agents don't replace the operator -- they augment decision-making by handling data correlation, technique mapping, and report generation while keeping humans in the loop for all active operations.

## Architecture

```
                          +------------------+
                          |     CLI / MCP    |
                          +--------+---------+
                                   |
                    +--------------+--------------+
                    |              |              |
              +-----+----+  +-----+----+  +-----+----+
              |  Recon   |  | Attack   |  |  Vuln    |
              |  Agent   |  | Path     |  | Analyst  |
              |          |  | Agent    |  | Agent    |
              +-----+----+  +-----+----+  +-----+----+
                    |              |              |
              +-----+--------------+--------------+-----+
              |                                         |
        +-----+------+                          +------+------+
        |   Tools    |                          |  Knowledge  |
        |            |                          |             |
        | - nmap     |                          | - MITRE     |
        | - nuclei   |                          |   ATT&CK    |
        | - subdomain|                          | - CVE/NVD   |
        | - web recon|                          | - TTP maps  |
        | - OSINT    |                          |             |
        +------------+                          +-------------+
              |                                        |
        +-----+----------------------------------------+-----+
        |              LLM Providers                         |
        |          (Anthropic / OpenAI)                      |
        +----------------------------------------------------+
```

## Installation

```bash
# Clone the repository
git clone https://github.com/zachmarmolejo/red-ai.git
cd red-ai

# Install in development mode
pip install -e ".[dev]"

# Copy and configure environment
cp .env.example .env
# Edit .env with your API keys
```

### Requirements

- Python 3.11+
- An API key for Anthropic (Claude) or OpenAI
- Optional: nmap, nuclei for active scanning

## Quick Start

### 1. Set your API key

```bash
export ANTHROPIC_API_KEY=sk-ant-...
```

### 2. Run reconnaissance

```bash
# Passive recon synthesis (no active scanning)
red-ai recon example.com -o recon.json

# With verbose output
red-ai recon example.com -o recon.json -v
```

### 3. Generate attack paths

```bash
red-ai attack-path --input recon.json -o attack_paths.json
```

### 4. Analyze vulnerabilities

```bash
red-ai analyze --input scan_results.json -o vulns.json
```

### 5. Generate a report

```bash
red-ai report --input findings.json --output report.md
```

## Agents

### Recon Agent
Takes a target and runs available recon tools (subdomain enumeration, web fingerprinting, OSINT), then synthesizes findings into a structured report with MITRE ATT&CK mappings.

### Attack Path Agent
Analyzes recon data to identify viable attack paths. Ranks paths by feasibility and impact, mapping each step to ATT&CK techniques with recommended tools.

### Vulnerability Analyst Agent
Takes scan output (nmap, nuclei), correlates findings with CVE data from NVD, and produces severity-rated vulnerability assessments with remediation guidance.

### Report Agent
Combines all previous agent outputs into a professional penetration test report with executive summary, methodology, detailed findings, and prioritized recommendations.

## Tools

| Tool | Description | Active/Passive |
|------|-------------|----------------|
| `nmap_scan` | Port scanning and service detection | Active |
| `subdomain_enum` | Subdomain discovery via crt.sh | Passive |
| `web_recon` | HTTP header analysis and tech fingerprinting | Active |
| `osint_lookup` | DNS, reverse DNS, Shodan integration | Passive |
| `nuclei_scan` | Vulnerability scanning with nuclei | Active |
| `mitre_lookup` | MITRE ATT&CK technique lookup | Offline |
| `cve_lookup` | CVE details from NVD API | Passive |

Active tools (nmap, nuclei) default to command-preparation mode -- they format the command for you to review and run. Set `auto_execute=True` to run them directly.

## MCP Integration

red-ai includes an MCP server that exposes its tools to Claude Code or any MCP-compatible client.

### Setup with Claude Code

Add to your Claude Code MCP configuration:

```json
{
  "mcpServers": {
    "red-ai": {
      "command": "red-ai",
      "args": ["mcp-server"],
      "env": {
        "ANTHROPIC_API_KEY": "your-key-here"
      }
    }
  }
}
```

### Available MCP Tools

- `recon_synthesize` -- Run reconnaissance synthesis on a target
- `generate_attack_paths` -- Generate attack paths from recon data
- `analyze_vulnerabilities` -- Analyze scan results for vulnerabilities
- `lookup_cve` -- Look up CVE details
- `lookup_mitre` -- Look up MITRE ATT&CK techniques

## Configuration

Configuration is loaded from environment variables (with optional `.env` file):

| Variable | Default | Description |
|----------|---------|-------------|
| `ANTHROPIC_API_KEY` | -- | Anthropic API key |
| `OPENAI_API_KEY` | -- | OpenAI API key |
| `RED_AI_PROVIDER` | `anthropic` | LLM provider (`anthropic` or `openai`) |
| `RED_AI_MODEL` | `claude-sonnet-4-20250514` | Model identifier |
| `RED_AI_MAX_TOKENS` | `4096` | Max tokens per completion |
| `SHODAN_API_KEY` | -- | Optional Shodan API key for OSINT |

## Examples

See the `examples/` directory:

- **`recon_workflow.py`** -- Complete pipeline: recon, vuln analysis, attack paths, report
- **`attack_path_example.py`** -- Attack path generation from sample recon data (includes offline TTP mapping demo)

```bash
python examples/recon_workflow.py example.com
python examples/attack_path_example.py
```

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest -v

# Lint
ruff check src/ tests/

# Format
ruff format src/ tests/

# Type check
mypy src/
```

## License

MIT
