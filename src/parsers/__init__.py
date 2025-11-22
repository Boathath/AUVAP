"""Parser package - Scan parsers and integration functions"""

import logging
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional

from src.models.cve_candidate import CVECandidate
from src.parsers.cve_mapper import CVEMapper
from src.parsers.nessus_parser import NessusParser
from src.parsers.nmap_parser import NmapParser
from src.enrichers.nvd_enricher import NVDEnricher


logger = logging.getLogger(__name__)


def parse_scan_file(file_path: Path, 
                    scan_type: Optional[str] = None) -> List[CVECandidate]:
    """
    Auto-detect scan type and parse file
    
    Args:
        file_path: Path to scan file
        scan_type: Optional override ('nessus' or 'nmap')
    
    Returns:
        List of CVE candidates
    """
    if not isinstance(file_path, Path):
        file_path = Path(file_path)
    
    if not file_path.exists():
        raise FileNotFoundError(f"Scan file not found: {file_path}")
    
    # Auto-detect scan type if not specified
    if scan_type is None:
        scan_type = _detect_scan_type(file_path)
    
    logger.info(f"Parsing {scan_type} scan file: {file_path}")
    
    # Initialize mapper
    cve_mapper = CVEMapper()
    
    # Parse based on type
    if scan_type == 'nessus':
        parser = NessusParser(cve_mapper)
        return parser.parse_file(file_path)
    elif scan_type == 'nmap':
        parser = NmapParser(cve_mapper)
        return parser.parse_file(file_path)
    else:
        raise ValueError(f"Unknown scan type: {scan_type}")


def _detect_scan_type(file_path: Path) -> str:
    """Auto-detect scan type from file"""
    # Check file extension
    if file_path.suffix.lower() == '.nessus':
        return 'nessus'
    
    # Check XML root element
    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
        
        if root.tag == 'NessusClientData_v2':
            return 'nessus'
        elif root.tag == 'nmaprun':
            return 'nmap'
        else:
            logger.warning(f"Unknown XML root element: {root.tag}")
            return 'unknown'
    except ET.ParseError:
        logger.error(f"Failed to parse XML file: {file_path}")
        return 'unknown'
    except Exception as e:
        logger.error(f"Error detecting scan type: {e}")
        return 'unknown'


def enrich_candidates(candidates: List[CVECandidate],
                     cache_file: Optional[Path] = None,
                     api_key: Optional[str] = None) -> List[CVECandidate]:
    """
    Enrich all CVE candidates with NVD data
    
    Args:
        candidates: List of CVE candidates
        cache_file: Path to NVD cache file (defaults to config/nvd_cache.json)
        api_key: Optional NVD API key
    
    Returns:
        List of enriched CVE candidates
    """
    if not candidates:
        logger.warning("No candidates to enrich")
        return []
    
    # Default cache file
    if cache_file is None:
        cache_file = Path(__file__).parent.parent.parent / 'config' / 'nvd_cache.json'
    
    logger.info(f"Enriching {len(candidates)} CVE candidates")
    
    # Initialize enricher
    enricher = NVDEnricher(cache_file, api_key)
    
    # Enrich batch
    enriched = enricher.enrich_batch(candidates)
    
    logger.info(f"Enrichment complete: {len(enriched)} CVEs")
    return enriched


__all__ = [
    'CVEMapper',
    'NessusParser',
    'NmapParser',
    'parse_scan_file',
    'enrich_candidates',
]
