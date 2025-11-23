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
        """Evaluate tool execution result prompt (legacy)"""
        return PromptTemplates.evaluate_result_enhanced(
            cve, tool_name, tool_output, expected_result
        )

    @staticmethod
    def evaluate_result_enhanced(
        cve: CVECandidate, tool_name: str, tool_output: str, expected_result: str
    ) -> str:
        """Enhanced evaluation with STRICT distinction between detection and exploitation"""
        return f"""Evaluate if {cve.cve_id} was EXPLOITED or only CONFIRMED based on tool execution.

CVE: {cve.cve_id}
Target: {cve.get_target_string()}
Service: {cve.service} {cve.version or ''}
Description: {cve.description or 'No description'}

Tool executed: {tool_name}
Expected result: {expected_result}

Actual output:
{tool_output}

Analyze the output and determine:
1. Was the vulnerability ACTUALLY EXPLOITED with real attack success?
2. Or was it only DETECTED/CONFIRMED without exploitation?
3. What specific evidence proves your conclusion?

Return ONLY valid JSON:
{{
  "verdict": "EXPLOITED|CONFIRMED|FALSE_POSITIVE|INCONCLUSIVE",
  "confidence": 0-100,
  "evidence": ["specific observation 1", "observation 2", "..."]
}}

CRITICAL verdict definitions - BE STRICT:

EXPLOITED: Real exploitation SUCCESS with concrete proof
  Requirements:
  - Metasploit: Session opened, shell obtained, meterpreter active
  - Direct proof: Command executed, data exfiltrated, shell prompt visible
  - Concrete indicators: "session 1 opened", "shell>", "uid=0(root)", "meterpreter >"
  DO NOT use EXPLOITED for: version checks, "vulnerable" messages, NSE detection scripts

CONFIRMED: Vulnerability EXISTS but NOT actively exploited
  Requirements:
  - Nmap NSE: Reports "vulnerable" or "state: vulnerable"
  - Version check: Service version matches vulnerable range
  - Metasploit check: Module reports "appears vulnerable" or "check successful"
  - Detection indicators: "target appears vulnerable", "CVE-XXXX vulnerable"
  USE THIS when tool only detects or identifies vulnerability presence

FALSE_POSITIVE: Strong evidence vulnerability does NOT exist
  Requirements:
  - Patch installed, version not vulnerable, service misconfigured
  - Tool explicitly says "not vulnerable" or "patched"
  - Clear evidence of mitigation or protection

INCONCLUSIVE: Cannot determine with confidence
  Requirements:
  - Network errors, timeouts, ambiguous output
  - Insufficient evidence either way
  - Tool failure or execution error

STRICT RULES:
1. Default to CONFIRMED if you see "vulnerable" without exploitation proof
2. Only use EXPLOITED if you see actual shell, session, RCE execution, or data exfiltration
3. Version detection alone equals CONFIRMED, never EXPLOITED
4. "Appears vulnerable" equals CONFIRMED, never EXPLOITED
5. Network errors or timeouts equal INCONCLUSIVE, never FALSE_POSITIVE
6. When uncertain between EXPLOITED and CONFIRMED, always choose CONFIRMED
7. When uncertain between FALSE_POSITIVE and INCONCLUSIVE, always choose INCONCLUSIVE

Evidence requirements:
- For EXPLOITED: Quote exact line showing shell, session, or RCE proof
- For CONFIRMED: Quote line showing "vulnerable" detection or version match
- For FALSE_POSITIVE: Quote evidence of patch or protection mechanism
- For INCONCLUSIVE: Quote error message or ambiguous output
- Always be specific and quote actual output text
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
    def plan_fallback_exploitation(cve: CVECandidate, tool_name: str) -> str:
        """Generate fallback exploitation plan for a specific tool"""
        return f"""Generate a fallback verification plan for CVE {cve.cve_id} using {tool_name}.

CVE: {cve.cve_id}
Target: {cve.get_target_string()}
Service: {cve.service} {cve.version or '(version unknown)'}
CVSS: {cve.cvss_score or 'N/A'}
Severity: {cve.severity or 'UNKNOWN'}
Description: {cve.description or 'No description'}

Primary verification attempt was inconclusive. Generate parameters for {tool_name} as a fallback verification method.

CRITICAL: You must respond with ONLY a valid JSON object. No markdown, no explanations, no code blocks.

Required JSON format:
{{
  "params": {{"target": "{cve.target}", "port": {cve.port}, "additional_param": "value"}},
  "expected_result": "What output indicates vulnerability"
}}

Tool-specific guidance:
- nmap_scan: Use comprehensive NSE scripts (--script vuln or specific CVE scripts)
- metasploit_exploit: Try check method first before full exploit
- patch_check: Verify patch status via SSH/WinRM remote command execution

Respond with JSON only:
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
