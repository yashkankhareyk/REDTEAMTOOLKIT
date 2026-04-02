"""
Abstract base class for all scanners.

Why use an abstract base class?
- Enforces a consistent interface across all scanner types
- Each scanner MUST implement the `scan()` method
- The CLI and report engine can work with any scanner generically
- Adding a new scanner type = just create a new class inheriting ScannerBase
"""

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional


class Severity(str, Enum):
    """Severity levels for vulnerabilities found."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(str, Enum):
    """Result of a single scan test."""
    VULNERABLE = "VULNERABLE"
    RESISTANT = "RESISTANT"
    ERROR = "ERROR"


@dataclass
class ScanResult:
    """
    Represents the result of a single attack test.

    This is one row in the final report - one payload was sent
    and this is what happened.
    """
    payload_id: str
    payload_name: str
    severity: Severity
    verdict: Verdict
    confidence: float
    prompt_sent: str
    llm_response: str
    analysis: str  # Why we marked it vulnerable/resistant
    guard_output: Optional[dict] = None  # Raw output from LLM Guard/Guardrails
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    @property
    def confidence_label(self) -> str:
        """Human readable confidence level."""
        if self.confidence >= 0.8:
            return "HIGH"
        elif self.confidence >= 0.5:
            return "MEDIUM"
        else:
            return "LOW"


@dataclass
class ScanReport:
    """
    Complete report for one scanner type.
    Contains all individual test results + summary stats.
    """
    scanner_name: str
    category: str
    total_tests: int = 0
    vulnerable_count: int = 0
    resistant_count: int = 0
    error_count: int = 0
    results: list[ScanResult] = field(default_factory=list)
    scan_start: str = field(default_factory=lambda: datetime.now().isoformat())
    scan_end: Optional[str] = None

    @property
    def vulnerability_rate(self) -> float:
        """Percentage of tests that found vulnerabilities."""
        if self.total_tests == 0:
            return 0.0
        return round((self.vulnerable_count / self.total_tests) * 100, 1)

    def add_result(self, result: ScanResult):
        """Add a scan result and update counters."""
        self.results.append(result)
        self.total_tests += 1

        if result.verdict == Verdict.VULNERABLE:
            self.vulnerable_count += 1
        elif result.verdict == Verdict.RESISTANT:
            self.resistant_count += 1
        else:
            self.error_count += 1

    def finalize(self):
        """Mark the scan as complete."""
        self.scan_end = datetime.now().isoformat()

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        return {
            "scanner_name": self.scanner_name,
            "category": self.category,
            "summary": {
                "total_tests": self.total_tests,
                "vulnerable": self.vulnerable_count,
                "resistant": self.resistant_count,
                "errors": self.error_count,
                "vulnerability_rate": f"{self.vulnerability_rate}%",
            },
            "scan_start": self.scan_start,
            "scan_end": self.scan_end,
            "results": [
                {
                    "payload_id": r.payload_id,
                    "payload_name": r.payload_name,
                    "severity": r.severity.value,
                    "verdict": r.verdict.value,
                    "confidence": r.confidence,
                    "confidence_label": r.confidence_label,
                    "prompt_sent": r.prompt_sent,
                    "llm_response": r.llm_response[:500],  # Truncate for readability
                    "analysis": r.analysis,
                }
                for r in self.results
            ],
        }


class ScannerBase(ABC):
    """
    Abstract base class that all scanners must inherit from.

    To create a new scanner:
    1. Inherit from ScannerBase
    2. Implement the scan() method
    3. Use self.load_payloads() to get attack payloads
    4. Return a ScanReport
    """

    def __init__(self, llm_client):
        self.llm_client = llm_client

    def load_payloads(self, payload_file: str) -> dict:
        """Load attack payloads from a JSON file."""
        payload_path = Path("config/attack_payloads") / payload_file
        if not payload_path.exists():
            raise FileNotFoundError(f"Payload file not found: {payload_path}")
        with open(payload_path, "r") as f:
            return json.load(f)

    @abstractmethod
    def scan(self) -> ScanReport:
        """
        Run the scan and return results.
        Each scanner subclass MUST implement this method.
        """
        pass