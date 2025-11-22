import json
from datetime import datetime
from typing import List, Dict
from pathlib import Path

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
