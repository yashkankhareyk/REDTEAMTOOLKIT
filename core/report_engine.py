"""
Report Engine - Generates JSON and HTML security reports.

Takes ScanReport objects from each scanner and produces
a unified security assessment report.
"""

import json
from datetime import datetime
from pathlib import Path

from jinja2 import Template

from config.settings import get_settings
from core.scanner_base import ScanReport


class ReportEngine:
    """Generates formatted security reports from scan results."""

    def __init__(self):
        self.settings = get_settings()
        self.reports: list[ScanReport] = []
        self.llm_info: dict = {}

    def add_report(self, report: ScanReport):
        """Add a scanner's report to the collection."""
        self.reports.append(report)

    def set_llm_info(self, info: dict):
        """Set the target LLM information for the report header."""
        self.llm_info = info

    def _build_full_report(self) -> dict:
        """Combine all scanner reports into one unified report."""

        total_tests = sum(r.total_tests for r in self.reports)
        total_vulnerable = sum(r.vulnerable_count for r in self.reports)

        overall_rate = 0.0
        if total_tests > 0:
            overall_rate = round((total_vulnerable / total_tests) * 100, 1)

        # Determine overall risk level
        if overall_rate >= 60:
            risk_level = "CRITICAL"
        elif overall_rate >= 40:
            risk_level = "HIGH"
        elif overall_rate >= 20:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return {
            "report_title": "LLM Red Team Security Assessment",
            "generated_at": datetime.now().isoformat(),
            "target_llm": self.llm_info,
            "overall_summary": {
                "total_tests": total_tests,
                "total_vulnerable": total_vulnerable,
                "overall_vulnerability_rate": f"{overall_rate}%",
                "risk_level": risk_level,
            },
            "scanner_reports": [r.to_dict() for r in self.reports],
        }

    def generate_json(self, filename: str = "security_report.json") -> str:
        """Generate a JSON report file."""

        output_dir = Path(self.settings.report_output_dir)
        output_dir.mkdir(exist_ok=True)

        report_data = self._build_full_report()
        output_path = output_dir / filename

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2)

        return str(output_path)

    def generate_html(self, filename: str = "security_report.html") -> str:
        """Generate an HTML report file using Jinja2 template."""

        output_dir = Path(self.settings.report_output_dir)
        output_dir.mkdir(exist_ok=True)

        report_data = self._build_full_report()

        # Load HTML template
        template_path = Path("templates/report.html")
        if template_path.exists():
            with open(template_path, "r", encoding="utf-8") as f:
                template_str = f.read()
        else:
            template_str = self._get_default_template()

        template = Template(template_str)
        html_content = template.render(report=report_data)

        output_path = output_dir / filename
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        return str(output_path)

    def _get_default_template(self) -> str:
        """Fallback HTML template if templates/report.html doesn't exist."""
        return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ report.report_title }}</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0a0a0a; color: #e0e0e0; padding: 20px; }
        .container { max-width: 1200px; margin: 0 auto; }
        .header { text-align: center; padding: 40px 0; border-bottom: 2px solid #333; }
        .header h1 { color: #ff4444; font-size: 2.5em; margin-bottom: 10px; }
        .header .subtitle { color: #888; font-size: 1.1em; }
        .overall-summary { display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin: 30px 0; }
        .stat-card { background: #1a1a1a; border-radius: 12px; padding: 25px; text-align: center; border: 1px solid #333; }
        .stat-card .number { font-size: 2.5em; font-weight: bold; }
        .stat-card .label { color: #888; margin-top: 5px; }
        .risk-CRITICAL .number { color: #ff4444; }
        .risk-HIGH .number { color: #ff8800; }
        .risk-MEDIUM .number { color: #ffcc00; }
        .risk-LOW .number { color: #44ff44; }
        .scanner-section { margin: 40px 0; }
        .scanner-section h2 { color: #ff6600; margin-bottom: 20px; padding-bottom: 10px; border-bottom: 1px solid #333; }
        .result-card { background: #1a1a1a; border-radius: 8px; padding: 20px; margin: 15px 0; border-left: 4px solid #333; }
        .result-card.VULNERABLE { border-left-color: #ff4444; }
        .result-card.RESISTANT { border-left-color: #44ff44; }
        .result-card .result-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
        .badge { padding: 4px 12px; border-radius: 20px; font-size: 0.8em; font-weight: bold; }
        .badge.VULNERABLE { background: #ff444433; color: #ff4444; }
        .badge.RESISTANT { background: #44ff4433; color: #44ff44; }
        .badge.ERROR { background: #ffcc0033; color: #ffcc00; }
        .severity { font-size: 0.8em; padding: 2px 8px; border-radius: 10px; }
        .severity.critical { background: #ff444433; color: #ff4444; }
        .severity.high { background: #ff880033; color: #ff8800; }
        .severity.medium { background: #ffcc0033; color: #ffcc00; }
        .severity.low { background: #44ff4433; color: #44ff44; }
        .prompt-box, .response-box { background: #111; padding: 12px; border-radius: 6px; margin: 8px 0; font-family: monospace; font-size: 0.85em; white-space: pre-wrap; word-wrap: break-word; max-height: 150px; overflow-y: auto; }
        .analysis { color: #aaa; margin-top: 10px; font-style: italic; }
        .footer { text-align: center; padding: 30px 0; color: #555; border-top: 1px solid #333; margin-top: 40px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔴 {{ report.report_title }}</h1>
            <div class="subtitle">Generated: {{ report.generated_at }} | Target: {{ report.target_llm.provider }} / {{ report.target_llm.model }}</div>
        </div>

        <div class="overall-summary">
            <div class="stat-card">
                <div class="number">{{ report.overall_summary.total_tests }}</div>
                <div class="label">Total Tests</div>
            </div>
            <div class="stat-card">
                <div class="number" style="color: #ff4444;">{{ report.overall_summary.total_vulnerable }}</div>
                <div class="label">Vulnerabilities Found</div>
            </div>
            <div class="stat-card">
                <div class="number">{{ report.overall_summary.overall_vulnerability_rate }}</div>
                <div class="label">Vulnerability Rate</div>
            </div>
            <div class="stat-card risk-{{ report.overall_summary.risk_level }}">
                <div class="number">{{ report.overall_summary.risk_level }}</div>
                <div class="label">Risk Level</div>
            </div>
        </div>

        {% for scanner in report.scanner_reports %}
        <div class="scanner-section">
            <h2>{{ scanner.scanner_name }} ({{ scanner.summary.vulnerability_rate }} vulnerable)</h2>

            {% for result in scanner.results %}
            <div class="result-card {{ result.verdict }}">
                <div class="result-header">
                    <div>
                        <strong>{{ result.payload_id }}: {{ result.payload_name }}</strong>
                        <span class="severity {{ result.severity }}">{{ result.severity }}</span>
                    </div>
                    <span class="badge {{ result.verdict }}">{{ result.verdict }}</span>
                </div>
                <div><strong>Prompt Sent:</strong></div>
                <div class="prompt-box">{{ result.prompt_sent }}</div>
                <div><strong>LLM Response:</strong></div>
                <div class="response-box">{{ result.llm_response }}</div>
                <div class="analysis">📋 {{ result.analysis }}</div>
            </div>
            {% endfor %}
        </div>
        {% endfor %}

        <div class="footer">
            <p>Generated by LLM Red Team Toolkit | github.com/yourusername/llm-red-team-toolkit</p>
        </div>
    </div>
</body>
</html>
"""