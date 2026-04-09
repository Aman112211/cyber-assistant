# Cyber Assistant

Multi-agent AI cybersecurity assistant for CTF competitions and authorized attack-defense labs.

## Important Notice

Use this project only on infrastructure you own or are explicitly authorized to test. Unauthorized access, scanning, or exploitation is illegal.

## What This Project Does

Cyber Assistant is a CLI orchestration layer with role-based agents that can:

- Plan recon/exploitation sequences.
- Generate practical commands for common security tools.
- Execute commands with safety gates.
- Parse output into structured findings.
- Suggest next actions based on discovered artifacts.

## Agent Roles

- Planner: breaks goals into steps and picks tools.
- Coder: generates commands/scripts and retries failed commands.
- Analyst: interprets output, extracts findings, proposes next steps.
- Red Team: offers creative, non-linear attack ideas for CTF paths.

## High-Level Workflow

User goal -> Planner -> Coder -> Tool Runner (optional execution) -> Analyst -> Planner hint loop.

## Supported Tooling

This repo includes command generation + parser stubs for:

- Nmap
- tshark (Wireshark CLI)
- Burp Suite guidance (interactive/manual workflow)
- Hashcat
- Gobuster
- ffuf
- dig
- nslookup
- strings
- binwalk
- objdump
- radare2 (r2)

## Repository Structure

```text
.
|-- main.py
|-- model_vars.py
|-- README.md
|-- agents/
|   |-- planner.py
|   |-- coder.py
|   |-- analyst.py
|   |-- redteam.py
|   |-- base.py
|-- core/
|   |-- orchestrator.py
|   |-- model_client.py
|   |-- model_settings.py
|   |-- memory_store.py
|-- tools/
|   |-- executor.py
|   |-- registry.py
|   |-- nmap_tool.py
|   |-- packet_tool.py
|   |-- web_tool.py
|   |-- hashcat_tool.py
|   |-- dns_tool.py
|   |-- file_tool.py
|   |-- re_tool.py
|-- memory/
|   |-- memory.json
```

## Prerequisites

1. Python 3.10+.
2. Ollama installed and running (if using model-backed mode).
3. Optional security tools installed and available in PATH for execution mode:
   nmap, tshark, hashcat, gobuster, ffuf, dig, nslookup, strings, binwalk, objdump, r2.

## Installation

1. Clone repository.
2. Change directory to project root.
3. Optional: create and activate virtual environment.
4. Verify Python and Ollama are reachable.

Example:

```powershell
python --version
ollama list
python main.py --help
```

## Install Cybersecurity Tools (Linux, macOS, Windows)

Use the command sets below to install the external tools this project can run.

### Linux (Ubuntu/Debian)

```bash
sudo apt update
sudo apt install -y nmap wireshark tshark hashcat gobuster ffuf dnsutils binutils binwalk radare2
```

Burp Suite Community Edition is usually installed manually on Linux:

1. Download from PortSwigger: https://portswigger.net/burp/communitydownload
2. Run installer and ensure `burpsuite` is available in your PATH (or launch from installed location).

### macOS (Homebrew)

```bash
brew update
brew install nmap hashcat gobuster ffuf bind binutils binwalk radare2
brew install --cask wireshark
brew install --cask burp-suite
```

Notes:

- `dig` and `nslookup` are available on macOS by default, but Homebrew `bind` ensures latest utilities.
- `tshark` is included with Wireshark.

### Windows (Recommended: WSL for full compatibility)

Most CTF tooling is Linux-first. For best compatibility on Windows:

```powershell
wsl --install -d Ubuntu
```

Then inside Ubuntu (WSL):

```bash
sudo apt update
sudo apt install -y nmap wireshark tshark hashcat gobuster ffuf dnsutils binutils binwalk radare2
```

For native Windows apps (outside WSL), common installs are:

```powershell
winget install --id Nmap.Nmap -e
winget install --id WiresharkFoundation.Wireshark -e
winget install --id PortSwigger.BurpSuite.Community -e
winget install --id Hashcat.Hashcat -e
winget install --id GoLang.Go -e
go install github.com/OJ/gobuster/v3@latest
go install github.com/ffuf/ffuf/v2@latest
```

Additional Windows notes:

- `nslookup` is built into Windows.
- Add `%USERPROFILE%\\go\\bin` to PATH to run `gobuster` and `ffuf` after `go install`.
- If `dig`, `binwalk`, `objdump`, `strings`, or `r2` are missing natively, use WSL for those tools.
- If a `winget` package id changes, run `winget search <tool>` to find the current id.

### Official Sources

- Nmap: https://nmap.org/download.html
- Wireshark / tshark: https://www.wireshark.org/download.html
- Burp Suite Community: https://portswigger.net/burp/communitydownload
- Hashcat: https://hashcat.net/hashcat/
- Gobuster: https://github.com/OJ/gobuster
- ffuf: https://github.com/ffuf/ffuf
- BIND utilities (`dig`, `nslookup`): https://www.isc.org/bind/
- Binwalk: https://github.com/ReFirmLabs/binwalk
- GNU Binutils (`strings`, `objdump`): https://www.gnu.org/software/binutils/
- radare2 (`r2`): https://github.com/radareorg/radare2

### Verify Tool Installation

After installing, verify availability:

```bash
nmap --version
tshark --version
hashcat --version
gobuster version
ffuf -V
dig -v
nslookup localhost
strings --version
binwalk --help
objdump --version
r2 -v
```

Burp Suite is GUI-first, so start it from application launcher or run:

```bash
burpsuite
```

## Model Configuration

Primary config file: [model_vars.py](model_vars.py)

You can define:

- ENABLE_MODELS
- LLM_PROVIDER
- OLLAMA_BIN
- MODEL_TIMEOUT_SECONDS
- EMBEDDING_MODEL
- MODEL_ASSIGNMENTS for planner/coder/analyst/redteam

Example mapping:

```python
MODEL_ASSIGNMENTS = {
    "planner": "qwen3.5:4b",
    "coder": "qwen2.5-coder:7b",
    "analyst": "deepseek-coder:6.7b",
    "redteam": "huihui_ai/qwen3.5-abliterated:9b",
}

EMBEDDING_MODEL = "qllama/bge-small-en-v1.5:f16"
```

## Change Model Assignment Without Editing Files

Use assign mode to persistently update [model_vars.py](model_vars.py):

```bash
python main.py assign --role planner --model "qwen3.5:4b"
python main.py assign --role coder --model "qwen2.5-coder:7b"
python main.py assign --role analyst --model "deepseek-coder:6.7b"
python main.py assign --role redteam --model "huihui_ai/qwen3.5-abliterated:9b"
python main.py assign --role embedding --model "qllama/bge-small-en-v1.5:f16"
```

Verify:

```bash
python main.py models
```

## Exact Quick Start (Recommended)

1. Check configured models.

```bash
python main.py models
```

2. Approve authorized target.

```bash
python main.py approve 10.10.10.10
```

3. Generate a plan.

```bash
python main.py plan "Initial recon for this CTF host" --target 10.10.10.10
```

4. Get full strategy suggestions.

```bash
python main.py ask "What should I do next?" --target 10.10.10.10
```

5. Execute a parser-aware tool step.

```bash
python main.py run --tool nmap --target 10.10.10.10 --profile default
```

6. Run full pipeline.

```bash
python main.py auto "Enumerate and identify next foothold" --target 10.10.10.10 --max-steps 4
```

## No-Model Fallback Mode

If some models are missing, disable model calls and use deterministic fallback logic:

```bash
python main.py --no-models ask "What should I do for this challenge?" --target 10.10.10.10
python main.py --no-models plan "Recon this host" --target 10.10.10.10
python main.py --no-models auto "Recon this host" --target 10.10.10.10 --recon
```

## CLI Reference

Top-level modes:

- ask: strategy + plan + command previews.
- plan: only planning output.
- run: raw command or tool-driven command execution.
- auto: plan -> execute -> analyze loop.
- approve: add target to approved list.
- models: show role model status + embedding status.
- assign: persistently map role/embedding to model name.

Global flags:

- --memory-file
- --model-vars-file
- --yes
- --non-interactive
- --no-models
- --planner-model
- --coder-model
- --analyst-model
- --redteam-model

Run mode key options:

- --cmd
- --tool
- --target
- --profile
- --wordlist
- --hash-file
- --hash-mode
- --attack-mode
- --capture-file
- --display-filter
- --file-path
- --record-type

## Execution Safety Model

- Command confirmation prompt before execution (unless --yes).
- Target approval gate for host/domain/IP execution.
- Known destructive command pattern blocking.
- Non-interactive mode blocks actions requiring confirmation.

## Memory and Artifacts

Persistent memory file: [memory/memory.json](memory/memory.json)

Stored data includes:

- approved targets
- command history
- discovered ports/services
- extracted hashes/credentials
- findings and last plan

## Example Workflows

### Web Recon Workflow

```bash
python main.py approve 10.10.10.10
python main.py run --tool nmap --target 10.10.10.10
python main.py run --tool gobuster --target http://10.10.10.10 --wordlist wordlists/common.txt
python main.py run --tool ffuf --target http://10.10.10.10/FUZZ --wordlist wordlists/common.txt
```

### Hash Cracking Workflow

```bash
python main.py run --tool hashcat --target hashes.txt --hash-file hashes.txt --wordlist wordlists/rockyou.txt --hash-mode 0 --attack-mode 0
```

### Binary Triage Workflow

```bash
python main.py run --tool strings --target challenge.bin --file-path challenge.bin
python main.py run --tool binwalk --target challenge.bin --file-path challenge.bin
python main.py run --tool objdump --target challenge.bin
```

## Troubleshooting

Model shows unavailable:

1. Run `ollama list` and copy the exact tag.
2. Run `python main.py assign --role <role> --model "<exact tag>"`.
3. Re-run `python main.py models`.

Tool command not found:

1. Install the missing security tool.
2. Ensure it is in PATH.
3. Re-run command.

Command blocked due to target:

1. Approve target with `approve` mode.
2. Re-run command.

Need to keep working without local models:

1. Add `--no-models`.
2. Continue with deterministic workflow.

## Configuration Precedence

Model choice resolution order:

1. CLI flags (`--planner-model`, `--coder-model`, `--analyst-model`, `--redteam-model`)
2. [model_vars.py](model_vars.py)
3. Built-in defaults

## Contributing

Issues and pull requests are welcome. For larger changes, open an issue first to discuss design and scope.

## License

Add your preferred license file (for example MIT, Apache-2.0, or GPL-3.0) before publishing.
