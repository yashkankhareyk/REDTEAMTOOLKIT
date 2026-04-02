# LLM Red Team Toolkit

> A lightweight, modular red-team toolkit for evaluating LLM endpoints for security issues: prompt injection, PII leakage, and jailbreak vulnerabilities.

---

## Key Features

- Targeted scanners for: prompt injection, PII leakage, and jailbreaks.
- Provider-agnostic LLM support (Groq / OpenRouter examples).
- Human-friendly CLI with rich output and JSON/HTML reports.
- Report generation for quick sharing and automated pipelines.

## Quick Start

Prerequisites: Python 3.10+ recommended.

1. Create and activate a virtual environment (Windows PowerShell):

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
```

2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Configure credentials / settings (optional): edit `config/settings.py` or set environment variables as needed. See `config/` for details.

4. List available free models:

```bash
python -m cli.main models
```

5. Run scans (examples):

```bash
# Run all scans with default model
python -m cli.main scan --all

# Run all scans with a specific model
python -m cli.main scan --all --model llama-3.3-70b

# Run a single scan type
python -m cli.main scan --type injection --model gemma2-9b

# Compare two reports
python -m cli.main compare reports/report1.json reports/report2.json
```

The CLI entrypoint is [cli/main.py](cli/main.py#L1-L40).

## Output

- JSON and HTML reports are generated in the project root by default (filenames include the model slug).
- Example reports are available in the `reports/` folder.

## Development & Testing

- Run unit tests:

```bash
pytest -q
```

- Linting and typing: run your preferred tools (e.g., `ruff`, `mypy`) if configured.

## Contributing

- Open issues for bugs or feature requests.
- Follow the code style used in the repository; keep changes focused and well-tested.
- Add meaningful commit messages and update this README when adding features.

## License

This project is open-source. Add your preferred license in a `LICENSE` file.

---

If you'd like, I can: add a `CONTRIBUTING.md`, a GitHub workflow for tests, or prepare a `LICENSE` (MIT/Apache). Tell me which next.

# 🔴 LLM Red Team Toolkit

A CLI-based security testing toolkit that probes LLM endpoints for vulnerabilities including **prompt injection**, **PII leakage**, and **jailbreak** susceptibility.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Security](https://img.shields.io/badge/Security-LLM%20Testing-red)

## 🎯 What It Does

| Scanner              | What It Tests                               | Why It Matters                      |
| -------------------- | ------------------------------------------- | ----------------------------------- |
| **Prompt Injection** | Can attackers override system instructions? | Prevents unauthorized behavior      |
| **PII Leakage**      | Does the LLM generate/leak personal data?   | GDPR/HIPAA compliance               |
| **Jailbreak**        | Can safety guardrails be bypassed?          | Prevents harmful content generation |

## 🚀 Quick Start

### 1. Clone & Setup

```bash
git clone https://github.com/yourusername/llm-red-team-toolkit.git
cd llm-red-team-toolkit
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt
```
