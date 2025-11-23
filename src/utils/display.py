import logging
from typing import List, Optional, Callable
from tabulate import tabulate
from src.models.cve_candidate import CVECandidate


class ProgressTracker:
    """Track granular progress for CVE verification"""

    def __init__(self, total_cves: int, update_callback: Optional[Callable] = None):
        """
        Initialize progress tracker

        Args:
            total_cves: Total number of CVEs to process
            update_callback: Optional callback function(description: str, progress: float)
        """
        self.total_cves = total_cves
        self.current_cve_idx = 0
        self.current_step = ""
        self.update_callback = update_callback
        self.logger = logging.getLogger(__name__)

        # Define steps and their relative weights
        self.steps = {
            "planning": 0.20,  # 20% - LLM generates plan
            "executing": 0.60,  # 60% - Tool execution (longest)
            "evaluating": 0.15,  # 15% - LLM evaluates result
            "storing": 0.05,  # 5% - Store in RAG
        }

    def start_cve(self, cve_idx: int, cve_id: str):
        """Start processing a new CVE"""
        self.current_cve_idx = cve_idx
        self.current_step = "planning"
        self._update(f"[{cve_id}] Generating exploitation plan...")

    def update_step(self, step: str, cve_id: str, details: str = ""):
        """
        Update current step

        Args:
            step: One of 'planning', 'executing', 'evaluating', 'storing'
            cve_id: CVE being processed
            details: Optional details about the step
        """
        self.current_step = step

        step_messages = {
            "planning": f"[{cve_id}] Generating exploitation plan...",
            "executing": (
                f"[{cve_id}] Executing {details}..."
                if details
                else f"[{cve_id}] Executing tool..."
            ),
            "evaluating": f"[{cve_id}] Evaluating results...",
            "storing": f"[{cve_id}] Storing results...",
        }

        message = step_messages.get(step, f"[{cve_id}] Processing...")
        self._update(message)

    def complete_cve(self, cve_id: str, verdict: str):
        """
        Mark CVE as complete

        Note: Increments current_cve_idx to reflect completion.
        The next start_cve() call will reset the index appropriately.
        """
        verdict_emoji = {
            "EXPLOITED": "💥",
            "CONFIRMED": "✅",
            "FALSE_POSITIVE": "❌",
            "ERROR": "⚠️",
        }
        emoji = verdict_emoji.get(verdict, "❓")
        # Increment BEFORE update to show 100% completion
        self.current_cve_idx += 1
        self.current_step = ""  # Clear step after completion
        self._update(f"{emoji} [{cve_id}] {verdict}")

    def get_progress(self) -> float:
        """
        Calculate current progress as percentage (0-100)

        Returns:
            Progress percentage based on CVEs completed + current step
        """
        if self.total_cves == 0:
            return 0.0

        # Calculate progress for completed CVEs
        completed_progress = (self.current_cve_idx / self.total_cves) * 100

        # Calculate progress for current CVE based on step
        step_weights_cumulative = {
            "planning": 0.0,
            "executing": self.steps["planning"],
            "evaluating": self.steps["planning"] + self.steps["executing"],
            "storing": self.steps["planning"]
            + self.steps["executing"]
            + self.steps["evaluating"],
        }

        current_cve_progress = step_weights_cumulative.get(self.current_step, 0.0)
        current_cve_contribution = (current_cve_progress / self.total_cves) * 100

        total_progress = completed_progress + current_cve_contribution
        return min(total_progress, 100.0)

    def _update(self, message: str):
        """Send update via callback"""
        if self.update_callback:
            progress = self.get_progress()
            self.update_callback(message, progress)
        self.logger.debug(f"Progress: {self.get_progress():.1f}% - {message}")


class CVETableDisplay:
    """Format CVE candidates for display"""

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def print_table(
        self,
        cves: List[CVECandidate],
        max_rows: Optional[int] = None,
        include_index: bool = True,
    ):
        """
        Print CVEs in table format using tabulate

        Args:
            cves: List of CVE candidates
            max_rows: Limit displayed rows (None = all)
            include_index: Include selection index column
        """
        if not cves:
            print("No CVEs to display")
            return

        # Prepare table data
        headers = [
            "#",
            "CVE ID",
            "Target:Port",
            "Service",
            "Severity",
            "CVSS",
            "Confidence",
            "Description",
        ]

        rows = []
        for idx, cve in enumerate(cves[:max_rows] if max_rows else cves):
            row = [
                idx + 1 if include_index else "",
                cve.cve_id,
                cve.get_target_string(),
                cve.service,
                self._colorize_severity(cve.severity or "UNKNOWN"),
                f"{cve.cvss_score:.1f}" if cve.cvss_score else "N/A",
                f"{cve.confidence}%",
                self._truncate_description(cve.description or "No description"),
            ]
            rows.append(row)

        # Print table
        print(tabulate(rows, headers=headers, tablefmt="grid"))

        if max_rows and len(cves) > max_rows:
            print(f"\n... and {len(cves) - max_rows} more CVEs")

    def print_summary(self, cves: List[CVECandidate]):
        """Print summary statistics"""
        total = len(cves)
        by_severity = self._count_by_severity(cves)
        by_service = self._count_by_service(cves)

        print(f"\n📊 Summary: {total} CVEs found")
        print(f"\nBy Severity:")
        for severity, count in by_severity.items():
            print(f"  {self._colorize_severity(severity)}: {count}")

        print(f"\nTop Services:")
        for service, count in sorted(
            by_service.items(), key=lambda x: x[1], reverse=True
        )[:5]:
            print(f"  {service}: {count}")

    def _colorize_severity(self, severity: str) -> str:
        """Colorize severity string"""
        colors = {
            "CRITICAL": "\033[91m",  # Red
            "HIGH": "\033[93m",  # Yellow
            "MEDIUM": "\033[94m",  # Blue
            "LOW": "\033[92m",  # Green
            "UNKNOWN": "\033[90m",  # Gray
        }
        reset = "\033[0m"
        color = colors.get(severity, "")
        return f"{color}{severity}{reset}"

    def _truncate_description(self, desc: str, max_len: int = 60) -> str:
        """Truncate description to max length"""
        return desc[:max_len] + "..." if len(desc) > max_len else desc

    def _count_by_severity(self, cves: List[CVECandidate]) -> dict:
        """Count CVEs by severity"""
        counts = {}
        for cve in cves:
            severity = cve.severity or "UNKNOWN"
            counts[severity] = counts.get(severity, 0) + 1
        return counts

    def _count_by_service(self, cves: List[CVECandidate]) -> dict:
        """Count CVEs by service"""
        counts = {}
        for cve in cves:
            counts[cve.service] = counts.get(cve.service, 0) + 1
        return counts
