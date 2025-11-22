import logging
from datetime import datetime
from typing import List, Dict, Optional
from pathlib import Path

from src.llm.llm_manager import LLMManager
from src.reporting.json_reporter import JSONReporter
from src.reporting.markdown_reporter import MarkdownReporter

class ReportGenerator:
    """Generate professional penetration test reports"""
    
    def __init__(self, llm_manager: Optional[LLMManager] = None):
        self.llm_manager = llm_manager
        self.logger = logging.getLogger(__name__)
    
    def generate_report(self, results: List[dict], summary: dict,
                       format: str = 'both', output_path: Optional[Path] = None) -> dict:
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
        else:
            output_path = Path(output_path)
        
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
