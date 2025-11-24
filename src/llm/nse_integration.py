"""
NSE integration utilities for LLM manager.

Uses a category-first approach with vulners for automatic CVE detection,
falling back to specific scripts only when they have dedicated NSE implementations.
"""

from typing import List, Dict, Any, Optional
from src.utils.logger import logger


class NSEIntegration:
    """NSE script selection and integration utilities."""
    
    # CVEs with dedicated NSE scripts - only add CVEs that have specific scripts
    CVE_SCRIPT_MAP: Dict[str, str] = {
        "CVE-2017-0144": "smb-vuln-ms17-010",  # EternalBlue
        "CVE-2008-4250": "smb-vuln-ms08-067",  # Conficker
        "CVE-2017-5638": "http-vuln-cve2017-5638",  # Struts2
        "CVE-2014-6271": "http-shellshock",  # Shellshock
        "CVE-2014-0160": "ssl-heartbleed",  # Heartbleed
        "CVE-2014-3566": "ssl-poodle",  # POODLE
        "CVE-2012-0002": "rdp-vuln-ms12-020",  # RDP
        "CVE-2015-4000": "ssl-dh-params",  # Logjam
    }
    
    # CVEs that can be detected via ssl-enum-ciphers (cipher/protocol issues)
    SSL_CIPHER_CVES = {
        "CVE-2015-2808",  # RC4/Bar Mitzvah
        "CVE-2015-0204",  # FREAK
        "CVE-2016-2183",  # SWEET32
        "CVE-2014-3566",  # POODLE (also has dedicated script)
        "CVE-2011-3389",  # BEAST
    }
    
    @classmethod
    def get_script_for_cve(cls, cve_id: str) -> Optional[str]:
        """Get the specific NSE script for a CVE if one exists."""
        return cls.CVE_SCRIPT_MAP.get(cve_id.upper())
    
    @classmethod
    def suggest_nse_scripts_for_cve(
        cls,
        cve_id: str,
        service: str,
        port: str,
        version: Optional[str] = None
    ) -> List[str]:
        """
        Suggest NSE scripts based on CVE and service information.
        
        Strategy:
        1. Always include 'vulners' for automatic CVE detection
        2. Add CVE-specific script if one exists
        3. Add ssl-enum-ciphers for SSL/TLS related CVEs
        4. Use 'vuln' category as fallback for comprehensive scanning
        
        Args:
            cve_id: CVE identifier
            service: Service name (http, ssh, smb, etc.)
            port: Port number
            version: Service version (optional)
            
        Returns:
            List of recommended NSE scripts
        """
        scripts: List[str] = []
        cve_upper = cve_id.upper()
        
        # 1. Check for CVE-specific script
        specific_script = cls.get_script_for_cve(cve_upper)
        if specific_script:
            scripts.append(specific_script)
        
        # 2. Check for SSL cipher-related CVEs
        if cve_upper in cls.SSL_CIPHER_CVES:
            scripts.append("ssl-enum-ciphers")
        
        # 3. Add vulners for automatic CVE detection based on service version
        scripts.append("vulners")
        
        # 4. If no specific script found, suggest using vuln category
        if not specific_script and cve_upper not in cls.SSL_CIPHER_CVES:
            # For unknown CVEs, vuln category does comprehensive checking
            scripts.append("vuln")
        
        # Remove duplicates while preserving order
        seen = set()
        unique_scripts = [s for s in scripts if not (s in seen or seen.add(s))]
        
        logger.debug(f"Suggested NSE scripts for {cve_id} ({service}:{port}): {unique_scripts}")
        return unique_scripts
    
    @classmethod
    def generate_nse_scan_command(
        cls,
        cve_id: str,
        target: str,
        port: str,
        service: str,
        version: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Generate NSE scan command parameters.
        
        Args:
            cve_id: CVE identifier
            target: Target IP address
            port: Target port
            service: Service name
            version: Service version (optional)
            
        Returns:
            Dictionary with nmap_scan parameters including NSE scripts
        """
        suggested_scripts = cls.suggest_nse_scripts_for_cve(
            cve_id, service, port, version
        )
        
        # Separate scripts from categories for proper handling
        categories = [s for s in suggested_scripts if s == "vuln"]
        scripts = [s for s in suggested_scripts if s != "vuln"]
        
        scan_params: Dict[str, Any] = {
            "target": target,
            "port": port,
            "scan_type": "nse",
            "nse_scripts": scripts,
            "nse_categories": categories,
            "output_format": "xml",
        }
        
        return scan_params
    
    @classmethod
    def is_cve_scannable(cls, cve_id: str) -> bool:
        """Check if there's a specific NSE script for this CVE."""
        return cve_id.upper() in cls.CVE_SCRIPT_MAP
