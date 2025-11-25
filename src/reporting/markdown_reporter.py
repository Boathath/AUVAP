import logging
from datetime import datetime
from typing import List, Dict, Optional
from pathlib import Path

from src.llm.llm_manager import LLMManager
from src.llm.prompts import PromptTemplates

class MarkdownReporter:
    """Generate Markdown format reports"""
    
    def __init__(self, llm_manager: Optional[LLMManager] = None):
        self.llm_manager = llm_manager
        self.logger = logging.getLogger(__name__)
    
    def generate(self, results: List[dict], summary: dict, output_path: Path):
        """Generate Markdown report"""
        
        # Use LLM for executive summary if available
        if self.llm_manager:
            exec_summary = self._generate_llm_summary(results, summary)
        else:
            exec_summary = self._generate_basic_summary(summary)
        
        sections = []
        
        # Header
        sections.append(self._generate_header(summary))
        
        # Executive Summary
        sections.append(f"## Executive Summary\n\n{exec_summary}\n")
        
        # Summary Stats
        sections.append(self._generate_stats_section(summary))
        
        # Verified Vulnerabilities
        verified = [r for r in results if r['verdict'] in ['EXPLOITED', 'CONFIRMED']]
        if verified:
            sections.append(self._generate_verified_section(verified))
        
        # False Positives
        fps = [r for r in results if r['verdict'] == 'FALSE_POSITIVE']
        if fps:
            sections.append(self._generate_fp_section(fps))
        
        # Errors
        errors = [r for r in results if r['verdict'] == 'ERROR']
        if errors:
            sections.append(self._generate_errors_section(errors))
        
        # Recommendations
        sections.append(self._generate_recommendations(verified))
        
        # Write report
        with open(output_path, 'w') as f:
            f.write('\n\n'.join(sections))
    
    def _generate_header(self, summary: dict) -> str:
        """Generate report header"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        return f"""# CVE Penetration Test Report

**Generated:** {timestamp}  
**Tool:** cve-pentest-cli v0.1.0  
**CVEs Tested:** {summary['total_cves']}
"""
    
    def _generate_stats_section(self, summary: dict) -> str:
        """Generate statistics section"""
        return f"""## Summary Statistics

| Metric | Count |
|--------|-------|
| Total CVEs Tested | {summary['total_cves']} |
| Exploited | {summary['exploited']} |
| Confirmed | {summary['confirmed']} |
| False Positives | {summary['false_positives']} |
| Errors | {summary['errors']} |
"""
    
    def _generate_verified_section(self, verified: List[dict]) -> str:
        """Generate verified vulnerabilities section with detailed exploitation information"""
        lines = ["## Verified Vulnerabilities\n"]
        
        for result in verified:
            lines.append(f"### {result['cve_id']} - {result['verdict']}\n")
            lines.append(f"**Target:** {result['target']}  ")
            lines.append(f"**Confidence:** {result['confidence']}%  ")
            lines.append(f"**Tool Used:** {result['tool_used']}  ")
            lines.append(f"**Execution Time:** {result.get('execution_time', 0)}s  ")
            lines.append(f"**Retries:** {result.get('retries', 0)}  \n")
            
            # Exploitation Details Section
            lines.append("#### Exploitation Details")
            if result['verdict'] == 'EXPLOITED':
                lines.append("**Status:** ✅ Successfully Exploited")
                lines.append("**Impact:** Remote Code Execution or Privilege Escalation achieved")
                lines.append("**Evidence Type:** Direct exploitation proof")
                lines.append("**Pentest Attempt:** ✅ Exploit was attempted and succeeded")
            elif result['verdict'] == 'CONFIRMED':
                lines.append("**Status:** ⚠️ Vulnerability Confirmed")
                lines.append("**Impact:** Vulnerability exists but not actively exploited")
                lines.append("**Evidence Type:** Vulnerability detection only")
                
                # Show pentest attempt details
                pentest_attempted = result.get('pentest_attempted', False)
                pentest_failures = result.get('pentest_failed_reasons', [])
                
                if pentest_attempted:
                    lines.append("**Pentest Attempt:** ❌ Exploit was attempted but failed")
                    if pentest_failures:
                        lines.append("**Exploit Failure Reasons:**")
                        for failure in pentest_failures:
                            lines.append(f"   - {failure}")
                    else:
                        lines.append("**Exploit Failure:** No session established despite exploit attempt")
                else:
                    lines.append("**Pentest Attempt:** ⚠️ No exploit attempt made - vulnerability check only")
            
            lines.append("")
            
            # Concrete Evidence Section
            lines.append("#### Concrete Evidence")
            evidence_list = result.get('evidence', [])
            if evidence_list:
                for i, evidence in enumerate(evidence_list, 1):
                    lines.append(f"{i}. {evidence}")
            else:
                lines.append("- No detailed evidence captured")
            lines.append("")
            
            # Exploitation Methodology Section - dynamically built based on actual data
            lines.append("#### Exploitation Methodology")
            pentest_attempted = result.get('pentest_attempted', False)
            tool_used = result.get('tool_used')
            
            # Check if methodology exists from cve_verifier
            existing_methodology = result.get('methodology', {})
            
            if tool_used == 'metasploit_exploit':
                lines.append("**Method:** Metasploit Framework")
                
                if pentest_attempted:
                    lines.append("**Process:**")
                    lines.append("1. Selected appropriate Metasploit exploit module")
                    lines.append("2. Configured exploit parameters for target")
                    lines.append("3. Executed exploit payload")
                    if result.get('verdict') == 'EXPLOITED':
                        lines.append("4. Successfully established session/shell access")
                    else:
                        lines.append("4. Exploit failed to achieve session/shell access")
                else:
                    lines.append("**Process:**")
                    lines.append("1. Selected appropriate Metasploit exploit module")
                    lines.append("2. Ran vulnerability check only")
                    lines.append("3. Did not attempt exploitation")
                    lines.append("4. Confirmed vulnerability exists")
                    
            elif tool_used == 'nmap_scan':
                # Key fix: Handle escalation case where Nmap detected but MSF was used
                if pentest_attempted:
                    lines.append("**Method:** Nmap Detection with Metasploit Escalation")
                    lines.append("**Process:**")
                    lines.append("1. Ran Nmap with NSE vulnerability scripts")
                    lines.append("2. Vulnerability indicators detected")
                    lines.append("3. Escalated to Metasploit for exploitation attempt")
                    if result.get('verdict') == 'EXPLOITED':
                        lines.append("4. Successfully established session/shell access")
                    else:
                        lines.append("4. Exploit attempted but failed to establish session")
                else:
                    lines.append("**Method:** Nmap NSE Script Verification")
                    lines.append("**Process:**")
                    lines.append("1. Ran Nmap with NSE vulnerability scripts")
                    lines.append("2. Analyzed script output for vulnerability indicators")
                    lines.append("3. Confirmed vulnerable service/version")
                    lines.append("4. Nmap does not perform exploitation - detection only")
            else:
                lines.append(f"**Method:** {tool_used or 'Unknown'}")
                if pentest_attempted:
                    lines.append("**Process:** Exploit was attempted but failed")
                else:
                    lines.append("**Process:** Vulnerability detection only")
            lines.append("")
            
            # Verification Details Section
            lines.append("#### Verification Details")
            lines.append(f"**Timestamp:** {result.get('timestamp', 'Unknown')}")
            if result.get('execution_time', 0) > 0:
                lines.append(f"**Performance:** Completed in {result.get('execution_time', 0)} seconds")
            if result.get('retries', 0) > 0:
                lines.append(f"**Reliability:** Required {result.get('retries', 0)} retry attempts")
            lines.append("")
            
            lines.append("---")
        
        return '\n'.join(lines)
    
    def _generate_fp_section(self, fps: List[dict]) -> str:
        """Generate false positives section with detailed explanations"""
        lines = ["## False Positives\n"]
        lines.append("The following CVEs were identified as false positives with detailed analysis:\n")
        
        for result in fps:
            lines.append(f"### {result['cve_id']} - False Positive")
            lines.append(f"**Target:** {result['target']}  ")
            lines.append(f"**Tool Used:** {result.get('tool_used', 'Unknown')}  ")
            lines.append(f"**Confidence:** {result.get('confidence', 0)}%  \n")
            
            # Why it's a false positive
            lines.append("#### Why This Is a False Positive")
            evidence_list = result.get('evidence', [])
            if evidence_list:
                for evidence in evidence_list:
                    lines.append(f"- {evidence}")
            else:
                lines.append("- No specific reason provided")
            
            # What was checked
            lines.append("#### Verification Process")
            if result.get('tool_used') == 'metasploit_exploit':
                lines.append("- Attempted exploitation with Metasploit framework")
                lines.append("- No session or shell access obtained")
                lines.append("- Target appears patched or not vulnerable")
            elif result.get('tool_used') == 'nmap_scan':
                lines.append("- Scanned with Nmap NSE vulnerability scripts")
                lines.append("- No vulnerability indicators found")
                lines.append("- Service version appears non-vulnerable")
            else:
                lines.append(f"- Verified using {result.get('tool_used', 'unknown tool')}")
                lines.append("- Vulnerability could not be confirmed")
            
            lines.append("")
            lines.append("---")
        
        return '\n'.join(lines)
    
    def _generate_errors_section(self, errors: List[dict]) -> str:
        """Generate errors section with detailed troubleshooting guidance"""
        lines = ["## Errors and Troubleshooting\n"]
        lines.append("The following CVEs encountered errors during testing with detailed analysis:\n")
        
        for result in errors:
            lines.append(f"### {result['cve_id']} - Error")
            lines.append(f"**Target:** {result['target']}  ")
            lines.append(f"**Tool Used:** {result.get('tool_used', 'Unknown')}  \n")
            
            # Error details
            lines.append("#### Error Details")
            evidence_list = result.get('evidence', [])
            if evidence_list:
                for evidence in evidence_list:
                    lines.append(f"- {evidence}")
            else:
                lines.append("- Unknown error occurred")
            
            # Troubleshooting guidance
            lines.append("#### Troubleshooting Guidance")
            error_msg = ' '.join(evidence_list).lower() if evidence_list else ''
            
            if 'network' in error_msg or 'connection' in error_msg or 'timeout' in error_msg:
                lines.append("**Network Connectivity Issues Detected:**")
                lines.append("1. Verify target system is reachable from the scanning host")
                lines.append("2. Check firewall rules between scanner and target")
                lines.append("3. Confirm target IP/hostname is correct")
                lines.append("4. Test basic connectivity: `ping <target_ip>`")
                lines.append("5. Check if required ports are open: `nmap -p <port> <target_ip>`")
                
            elif 'permission' in error_msg or 'unauthorized' in error_msg or 'access' in error_msg:
                lines.append("**Permission/Authorization Issues Detected:**")
                lines.append("1. Verify tool credentials are correct")
                lines.append("2. Check if tool has sufficient privileges")
                lines.append("3. For Metasploit: Ensure database access and proper workspace")
                lines.append("4. For Nmap: May require root privileges for certain scans")
                lines.append("5. Verify target service allows authentication")
                
            elif 'timeout' in error_msg:
                lines.append("**Timeout Issues Detected:**")
                lines.append("1. Increase tool timeout settings")
                lines.append("2. Check if target is under heavy load")
                lines.append("3. Verify network latency is acceptable")
                lines.append("4. Consider running during off-peak hours")
                
            else:
                lines.append("**General Troubleshooting Steps:**")
                lines.append("1. Verify tool installation and configuration")
                lines.append("2. Check system resources (memory, disk space)")
                lines.append("3. Review tool logs for detailed error information")
                lines.append("4. Try running the tool manually outside the framework")
                lines.append("5. Consider manual verification of this CVE")
            
            # User action recommendations
            lines.append("#### Recommended User Actions")
            lines.append("1. **Manual Verification:** Consider manually verifying this CVE")
            lines.append("2. **Retry Later:** Network or target issues may be temporary")
            lines.append("3. **Alternative Tools:** Try different verification methods")
            lines.append("4. **Documentation:** Check tool-specific documentation")
            lines.append("5. **Support:** If issue persists, report to system administrator")
            
            lines.append("")
            lines.append("---")
        
        return '\n'.join(lines)
    
    def _generate_recommendations(self, verified: List[dict]) -> str:
        """Generate recommendations section"""
        lines = ["## Recommendations\n"]
        
        if not verified:
            lines.append("No verified vulnerabilities found. Continue regular security monitoring.\n")
        else:
            lines.append("### Immediate Actions\n")
            
            # Group by CVE for patching recommendations
            cve_targets = {}
            for result in verified:
                cve_id = result['cve_id']
                if cve_id not in cve_targets:
                    cve_targets[cve_id] = []
                cve_targets[cve_id].append(result['target'])
            
            priority = 1
            for cve_id, targets in cve_targets.items():
                lines.append(f"{priority}. **Patch {cve_id}** on the following systems:")
                for target in targets:
                    lines.append(f"   - {target}")
                priority += 1
            
            lines.append("\n### Long-term Actions\n")
            lines.append("1. Implement a regular vulnerability scanning schedule")
            lines.append("2. Establish patch management procedures")
            lines.append("3. Deploy intrusion detection/prevention systems")
            lines.append("4. Conduct security awareness training")
        
        return '\n'.join(lines)
    
    def _generate_llm_summary(self, results: List[dict], summary: dict) -> str:
        """Generate executive summary using LLM"""
        if not self.llm_manager:
            return self._generate_basic_summary(summary)

        try:
            prompt = PromptTemplates.generate_report(results)
            response = self.llm_manager.call(prompt)
            return response
            
        except Exception as e:
            self.logger.warning(f"LLM summary generation failed: {e}")
            return self._generate_basic_summary(summary)
    
    def _generate_basic_summary(self, summary: dict) -> str:
        """Generate basic executive summary without LLM"""
        exploited = summary['exploited']
        confirmed = summary['confirmed']
        total_vulns = exploited + confirmed
        
        if total_vulns == 0:
            risk_level = "LOW"
            summary_text = "No exploitable vulnerabilities were identified during testing."
        elif exploited > 0:
            risk_level = "CRITICAL"
            summary_text = f"{exploited} vulnerability(ies) were successfully exploited, indicating immediate security risks."
        else:
            risk_level = "HIGH"
            summary_text = f"{confirmed} vulnerability(ies) were confirmed but not fully exploited."
        
        return f"""**Risk Level:** {risk_level}

{summary_text}

A total of {summary['total_cves']} CVEs were tested across the target environment. 
{summary['false_positives']} false positive(s) were identified and filtered out.

Immediate action is required to address the verified vulnerabilities listed in this report.
"""
