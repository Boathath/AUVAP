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
        """Generate verified vulnerabilities section"""
        lines = ["## Verified Vulnerabilities\n"]
        
        for result in verified:
            lines.append(f"### {result['cve_id']} - {result['verdict']}\n")
            lines.append(f"**Target:** {result['target']}  ")
            lines.append(f"**Confidence:** {result['confidence']}%  ")
            lines.append(f"**Tool Used:** {result['tool_used']}  \n")
            lines.append("**Evidence:**")
            for evidence in result.get('evidence', []):
                lines.append(f"- {evidence}")
            lines.append("")
        
        return '\n'.join(lines)
    
    def _generate_fp_section(self, fps: List[dict]) -> str:
        """Generate false positives section"""
        lines = ["## False Positives\n"]
        lines.append("The following CVEs were identified as false positives:\n")
        
        for result in fps:
            reason = result.get('evidence', ['No reason provided'])[0]
            lines.append(f"- **{result['cve_id']}** on {result['target']}: {reason}")
        
        return '\n'.join(lines)
    
    def _generate_errors_section(self, errors: List[dict]) -> str:
        """Generate errors section"""
        lines = ["## Errors\n"]
        lines.append("The following CVEs encountered errors during testing:\n")
        
        for result in errors:
            error_msg = result.get('evidence', ['Unknown error'])[0]
            lines.append(f"- **{result['cve_id']}** on {result['target']}: {error_msg}")
        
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
