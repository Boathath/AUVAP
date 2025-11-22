# Phase 8: Reporting

<objective>
Implement comprehensive report generation in JSON and Markdown formats. Reports should provide executive summaries, detailed findings, and actionable recommendations for stakeholders.

This is Phase 8 of 10.
</objective>

<context>
After CVE verification, users need professional reports for:
- Security teams (detailed technical findings)
- Management (executive summaries)
- Compliance (audit trails)

Located at `/home/jay/Auvap/AUVAP_LLM/`.
</context>

<requirements>
## Directory Structure

```
src/
└── reporting/
    ├── __init__.py
    ├── report_generator.py
    ├── json_reporter.py
    └── markdown_reporter.py
```

## Report Generator

File: `src/reporting/report_generator.py`

```python
class ReportGenerator:
    """Generate professional penetration test reports"""
    
    def __init__(self, llm_manager: Optional[LLMManager] = None):
        self.llm_manager = llm_manager
        self.logger = logging.getLogger(__name__)
    
    def generate_report(self, results: List[dict], summary: dict,
                       format: str = 'both', output_path: Path = None) -> dict:
        """
        Generate report in specified format(s)
        
        Args:
            results: List of CVE verification results
            summary: Results summary dict
            format: 'json', 'markdown', or 'both'
            output_path: Base output path (extensions added automatically)
        
        Returns:
            Dict with paths to generated reports
        """
        if output_path is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            output_path = Path(f"reports/pentest_{timestamp}")
        
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        generated = {}
        
        if format in ['json', 'both']:
            json_path = output_path.with_suffix('.json')
            JSONReporter().generate(results, summary, json_path)
            generated['json'] = str(json_path)
            self.logger.info(f"JSON report: {json_path}")
        
        if format in ['markdown', 'both']:
            md_path = output_path.with_suffix('.md')
            MarkdownReporter(self.llm_manager).generate(results, summary, md_path)
            generated['markdown'] = str(md_path)
            self.logger.info(f"Markdown report: {md_path}")
        
        return generated
```

## JSON Reporter

File: `src/reporting/json_reporter.py`

```python
class JSONReporter:
    """Generate JSON format reports"""
    
    def generate(self, results: List[dict], summary: dict, output_path: Path):
        """Generate JSON report"""
        report = {
            "report_metadata": {
                "generated_at": datetime.now().isoformat(),
                "generator": "cve-pentest-cli v0.1.0",
                "model_used": summary.get('model', 'unknown')
            },
            "summary": {
                "total_cves_tested": summary['total_cves'],
                "exploited": summary['exploited'],
                "confirmed": summary['confirmed'],
                "false_positives": summary['false_positives'],
                "errors": summary['errors'],
                "rag_session_id": summary.get('rag_session')
            },
            "verified_vulnerabilities": self._get_verified_vulns(results),
            "false_positives": self._get_false_positives(results),
            "errors": self._get_errors(results),
            "detailed_results": results
        }
        
        with open(output_path, 'w') as f:
            json.dump(report, f, indent=2)
    
    def _get_verified_vulns(self, results: List[dict]) -> List[dict]:
        """Extract exploited/confirmed CVEs"""
        return [r for r in results if r['verdict'] in ['EXPLOITED', 'CONFIRMED']]
    
    def _get_false_positives(self, results: List[dict]) -> List[dict]:
        """Extract false positives"""
        return [r for r in results if r['verdict'] == 'FALSE_POSITIVE']
    
    def _get_errors(self, results: List[dict]) -> List[dict]:
        """Extract errors"""
        return [r for r in results if r['verdict'] == 'ERROR']
```

## Markdown Reporter

File: `src/reporting/markdown_reporter.py`

```python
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
        try:
            prompt = PromptTemplates.generate_report(results)
            response = self.llm_manager.get_provider().call(prompt)
            
            if response.error or not response.content:
                return self._generate_basic_summary(summary)
            
            return response.content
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
```

## CLI Integration

Update `src/cli.py`:

```python
elif args.report:
    # Generate report from existing results
    print(f"📊 Generating report from: {args.report}")
    
    with open(args.report, 'r') as f:
        data = json.load(f)
    
    from src.reporting.report_generator import ReportGenerator
    
    generator = ReportGenerator(llm_manager=create_llm_manager())
    generated = generator.generate_report(
        results=data.get('results', []),
        summary=data.get('summary', {}),
        format=args.format,
        output_path=args.output
    )
    
    print(f"✅ Reports generated:")
    for fmt, path in generated.items():
        print(f"   {fmt}: {path}")
    
    return 0
```

## Testing

File: `tests/test_reporting.py`

```python
def test_json_reporter():
    """Test JSON report generation"""

def test_markdown_reporter():
    """Test Markdown report generation"""

def test_report_generator_both_formats():
    """Test generating both JSON and Markdown"""

def test_markdown_with_llm_summary():
    """Test LLM-generated executive summary"""

def test_recommendations_generation():
    """Test recommendation section generation"""
```

</requirements>

<implementation>
1. Implement JSON reporter (straightforward serialization)
2. Implement Markdown reporter with sections
3. Add LLM executive summary (optional enhancement)
4. Create ReportGenerator orchestrator
5. Integrate into CLI
6. Test report generation with sample results
</implementation>

<output>
- `./src/reporting/report_generator.py`
- `./src/reporting/json_reporter.py`
- `./src/reporting/markdown_reporter.py`
- Update `./src/cli.py` (add report generation)
- `./tests/test_reporting.py`
</output>

<verification>
1. **JSON report**: Generate and validate JSON structure
2. **Markdown report**: Generate and check all sections present
3. **Both formats**: Test generating both simultaneously
4. **LLM summary**: Test with mock LLM (check fallback to basic)
5. **Tests pass**: `pytest tests/test_reporting.py -v`
</verification>

<success_criteria>
- [ ] JSON reporter with complete structure
- [ ] Markdown reporter with 6+ sections
- [ ] LLM-generated executive summary (with fallback)
- [ ] Recommendations based on findings
- [ ] Both format options work
- [ ] Reports saved to correct paths
- [ ] CLI integration (--report flag)
- [ ] At least 5 test cases
</success_criteria>
