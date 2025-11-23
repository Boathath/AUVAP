"""
Prompt templates for LLM interactions.
"""

import json
from typing import List

from src.models.cve_candidate import CVECandidate


class PromptTemplates:
    """Task-specific prompt templates"""

    @staticmethod
    def plan_exploitation(cve: CVECandidate) -> str:
        """Generate exploitation plan prompt"""
        return f"""You are a penetration tester. Verify CVE {cve.cve_id} on {
            cve.get_target_string()
        }.

Service: {cve.service} {cve.version or '(version unknown)'}
CVSS: {cve.cvss_score or 'N/A'}
Severity: {cve.severity or 'UNKNOWN'}
Description: {cve.description or 'No description'}

Available tools:
- nmap_scan: Verify service version and detect vulnerabilities
- metasploit_exploit: Execute Metasploit exploit module
- patch_check: Check if patch is installed via SSH/WinRM

Your task: Choose the BEST tool to verify this vulnerability and provide parameters.

CRITICAL: You must respond with ONLY a valid JSON object. No markdown,
        no explanations, no code blocks.

Required JSON format:
{{
  "tool": "tool_name",
  "params": {{"target": "{cve.target}", "port": {cve.port}, "additional_param": "value"}},
  "rationale": "Why this tool and approach",
  "expected_result": "What output indicates vulnerability"
}}

Example valid response:
{{"tool": "nmap_scan", "params": {{"target": "192.168.1.100", "port": 80,
        "script": "http-vuln-cve2019-8262"}}, "rationale": "Use NSE script to check for CVE",
        "expected_result": "VULNERABLE found in output"}}

Choose wisely. Consider:
- Reliability of detection method
- Risk of false positives
- Least invasive approach first (nmap before metasploit)

Respond with JSON only:
"""

    @staticmethod
    def evaluate_result(
        cve: CVECandidate, tool_name: str, tool_output: str, expected_result: str
    ) -> str:
        """Evaluate tool execution result prompt"""
        return f"""Evaluate if {cve.cve_id} is exploitable based on tool execution.

CVE: {cve.cve_id}
Target: {cve.get_target_string()}
Service: {cve.service} {cve.version or ''}
Description: {cve.description or 'No description'}

Tool executed: {tool_name}
Expected result: {expected_result}

Actual output:
{tool_output}

Analyze the output and determine:
1. Does the output indicate the vulnerability exists?
2. Is this a true positive or false positive?
3. What evidence supports your conclusion?

Return ONLY valid JSON:
{{
  "verdict": "EXPLOITED|CONFIRMED|FALSE_POSITIVE",
  "confidence": 0-100,
  "evidence": ["specific observation 1", "observation 2", "..."]
}}

Verdict definitions:
- EXPLOITED: Successfully exploited (e.g., shell obtained, RCE confirmed)
- CONFIRMED: Vulnerability confirmed but not fully exploited
          (e.g., service version vulnerable, but no shell)
- FALSE_POSITIVE: Vulnerability does not exist
          (patch installed, wrong version, compensating controls)

Be conservative. Consider:
- Does output match expected vulnerable behavior?
- Are there compensating controls (firewall, IPS)?
- Is version check alone reliable?
"""

    @staticmethod
    def generate_report(results: List[dict]) -> str:
        """Generate final report prompt"""
        results_json = json.dumps(results, indent=2)

        return f"""Generate a professional penetration test report from these CVE
        verification results:

{results_json}

Include these sections:

1. Executive Summary
   - Total CVEs tested
   - Successfully exploited vulnerabilities
   - Confirmed vulnerabilities
   - False positives
   - Overall risk assessment

2. Verified Vulnerabilities
   - For each EXPLOITED/CONFIRMED CVE:
     - CVE ID and CVSS score
     - Target and service
     - Exploitation method
     - Evidence
     - Risk level

3. False Positives
   - List CVEs marked as false positives
   - Brief reason for each

4. Exploitation Details
   - Tools and modules used
   - Sessions established
   - Exploitation timeline

5. Recommendations
   - Prioritized patching list
   - Compensating controls
   - Remediation steps

Format as professional markdown. Be concise but thorough.
Use tables where appropriate. Include severity indicators.
"""

    @staticmethod
    def summarize_session(session_summary: dict) -> str:
        """Summarize RAG session prompt"""
        return f"""Analyze this penetration testing session and provide insights:

Session data:
- CVEs processed: {session_summary.get('total_cves', 0)}
- Exploited: {session_summary.get('exploited_count', 0)}
- Confirmed: {session_summary.get('confirmed_count', 0)}
- False Positives: {session_summary.get('false_positive_count', 0)}
- Tools used: {', '.join(session_summary.get('tools_used', []))}

Provide:
1. Pattern analysis (common false positives, effective tools)
2. Success rate by service type
3. Recommendations for future testing
4. Areas for improvement

Return markdown-formatted analysis.
"""
