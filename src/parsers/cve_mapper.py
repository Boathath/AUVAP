"""CVE Service Mapper - Maps services to known CVEs"""

import re
import logging
from typing import List, Tuple, Optional


class CVEMapper:
    """Maps services to known CVEs based on heuristics"""
    
    # Hardcoded CVE mappings for common services
    # Format: service_name -> [(cve_id, description, version_constraint)]
    # PRIORITY: Backdoors and known exploitable vulnerabilities listed first
    SERVICE_CVE_MAP = {
        'ssh': [
            ('CVE-2018-15473', 'OpenSSH user enumeration', '<7.8'),
            ('CVE-2016-10009', 'OpenSSH privilege escalation', '<7.4'),
            ('CVE-2016-10012', 'OpenSSH shared memory permissions', '<7.4'),
            ('CVE-2015-6564', 'OpenSSH password timeout bypass', '<7.0'),
        ],
        'http': [
            ('CVE-2014-6271', 'Shellshock RCE', 'Apache'),  # Moved up - works on Apache
            ('CVE-2017-5638', 'Apache Struts2 RCE', 'Struts'),
            ('CVE-2019-0211', 'Apache HTTP Server privilege escalation', '<2.4.39'),
            ('CVE-2021-41773', 'Apache path traversal', '<2.4.51'),
        ],
        'www': [  # Alias for http
            ('CVE-2014-6271', 'Shellshock RCE', 'Apache'),
            ('CVE-2017-5638', 'Apache Struts2 RCE', 'Struts'),
            ('CVE-2019-0211', 'Apache HTTP Server privilege escalation', '<2.4.39'),
        ],
        'smb': [
            ('CVE-2017-0144', 'EternalBlue SMBv1 RCE', 'SMBv1'),  # Prioritize SMBv1 (more common)
            ('CVE-2017-0143', 'EternalBlue variant', 'SMBv1'),
            ('CVE-2020-0796', 'SMBGhost compression RCE', 'SMBv3'),  # SMBv3 only, less common
        ],
        'rdp': [
            ('CVE-2019-0708', 'BlueKeep RCE', 'Windows'),
            ('CVE-2019-1181', 'RDP RCE variant', 'Windows'),
            ('CVE-2019-1182', 'RDP RCE variant', 'Windows'),
        ],
        'ftp': [
            # CRITICAL: vsftpd 2.3.4 backdoor - HIGHEST PRIORITY
            ('CVE-2011-2523', 'vsftpd 2.3.4 backdoor', 'vsftpd 2.3.4'),
            ('CVE-2015-1427', 'ProFTPD mod_copy RCE', 'ProFTPD'),
        ],
        'irc': [
            # CRITICAL: UnrealIRCd backdoor - HIGHEST PRIORITY
            ('CVE-2010-2075', 'UnrealIRCd 3.2.8.1 backdoor', 'Unreal'),
        ],
        'mysql': [
            ('CVE-2012-2122', 'MySQL authentication bypass', '<5.6.6'),
            ('CVE-2016-6662', 'MySQL privilege escalation', '<5.7.15'),
        ],
        'postgresql': [
            ('CVE-2019-9193', 'PostgreSQL code execution', '<11.3'),
            ('CVE-2018-1058', 'PostgreSQL privilege escalation', '<10.3'),
        ],
        'telnet': [
            ('CVE-2020-10188', 'Telnet authentication bypass', 'Telnet'),
        ],
        'vnc': [
            ('CVE-2019-8262', 'VNC authentication bypass', 'VNC'),
        ],
    }
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
    
    def map_service_to_cves(self, 
                           service: str, 
                           version: Optional[str] = None,
                           banner: Optional[str] = None) -> List[Tuple[str, int]]:
        """
        Map service to potential CVEs with confidence scores
        
        Args:
            service: Service name (e.g., 'ssh', 'http')
            version: Optional version string
            banner: Optional banner/product info
        
        Returns:
            List of (cve_id, confidence) tuples, sorted by confidence (highest first)
        """
        # Normalize service name
        service = service.lower().strip()
        
        # Check if service is in our mapping
        if service not in self.SERVICE_CVE_MAP:
            self.logger.debug(f"No CVE mappings found for service: {service}")
            return []
        
        results = []
        for cve_id, description, constraint in self.SERVICE_CVE_MAP[service]:
            confidence = self._calculate_confidence(
                service, version, banner, cve_id, description, constraint
            )
            if confidence > 0:
                results.append((cve_id, confidence))
        
        # Sort by confidence (highest first)
        results.sort(key=lambda x: x[1], reverse=True)
        
        self.logger.info(f"Mapped {len(results)} CVEs for service {service}")
        return results
    
    def _calculate_confidence(self,
                             service: str,
                             version: Optional[str],
                             banner: Optional[str],
                             cve_id: str,
                             description: str,
                             constraint: str) -> int:
        """
        Calculate confidence score for CVE applicability
        
        Returns:
            Confidence score (0-100)
        """
        confidence = 50  # Base confidence for service match
        
        # If no version info, return base confidence
        if not version and not banner:
            return confidence
        
        combined_info = f"{version or ''} {banner or ''}".lower()
        
        # CRITICAL FIX: Known backdoors get maximum confidence
        # vsftpd 2.3.4 backdoor - exact version match
        if cve_id == 'CVE-2011-2523':
            if 'vsftpd' in combined_info and '2.3.4' in combined_info:
                self.logger.info(f"BACKDOOR DETECTED: vsftpd 2.3.4 - confidence 100%")
                return 100
            elif 'vsftpd' in combined_info:
                # vsftpd detected but version unclear - still high priority
                return 75
        
        # UnrealIRCd backdoor CVE-2010-2075 - version 3.2.8.1 specifically
        if cve_id == 'CVE-2010-2075':
            if 'unreal' in combined_info:
                self.logger.info(f"BACKDOOR DETECTED: UnrealIRCd CVE-2010-2075 - confidence 95%")
                return 95
        
        # Check version constraint
        if version and constraint:
            if self._matches_version_constraint(version, constraint):
                confidence += 30  # Strong match
            else:
                confidence -= 20  # Version doesn't match
        
        # Check for product/technology keywords in banner
        if banner:
            constraint_lower = constraint.lower()
            # Check if constraint keyword appears in banner
            if any(keyword in combined_info for keyword in constraint_lower.split()):
                confidence += 20
        
        # SOFT FILTERING: Reduce confidence for unlikely matches, but don't eliminate completely
        # This allows CVEs to be considered but deprioritized during exploitation planning
        
        # Log4Shell requires Java/Log4j - reduce confidence if not present
        if cve_id == 'CVE-2021-44228':  # Log4Shell
            # Only applies if Log4j is actually present
            if 'log4j' not in combined_info and 'java' not in combined_info:
                self.logger.debug(f"Reducing confidence for {cve_id} - no Log4j indicators")
                confidence -= 30  # Reduce but don't eliminate
        
        # SMBGhost (CVE-2020-0796) requires Windows + SMBv3
        if cve_id == 'CVE-2020-0796':
            if 'smbv3' not in combined_info and 'smb3' not in combined_info:
                self.logger.debug(f"Reducing confidence for {cve_id} - not SMBv3")
                confidence -= 30  # Reduce but don't eliminate to SMBv1/v2
        
        # Ensure confidence stays in 0-100 range
        confidence = max(0, min(100, confidence))
        
        return confidence
    
    def _matches_version_constraint(self, version: str, constraint: str) -> bool:
        """
        Check if version matches constraint
        
        Args:
            version: Version string (e.g., "7.6p1", "2.4.29")
            constraint: Constraint string (e.g., "<7.8", "2.3.4", "Struts")
        
        Returns:
            True if version matches constraint
        """
        # If constraint is a product name (no version operators), check for substring
        if not any(op in constraint for op in ['<', '>', '=']):
            return constraint.lower() in version.lower()
        
        # Parse version constraint
        if constraint.startswith('<'):
            target_version = constraint[1:].strip()
            return self._compare_versions(version, target_version) < 0
        elif constraint.startswith('>'):
            target_version = constraint[1:].strip()
            return self._compare_versions(version, target_version) > 0
        elif constraint.startswith('='):
            target_version = constraint[1:].strip()
            return self._compare_versions(version, target_version) == 0
        else:
            # Exact match
            return version.lower() == constraint.lower()
    
    def _compare_versions(self, version1: str, version2: str) -> int:
        """
        Compare two version strings
        
        Returns:
            -1 if version1 < version2
             0 if version1 == version2
             1 if version1 > version2
        """
        # Extract numeric parts from version strings
        def extract_numbers(v):
            # Remove non-numeric suffixes (like 'p1', '-ubuntu', etc.)
            v = re.split(r'[a-zA-Z-]', v)[0]
            parts = []
            for part in v.split('.'):
                try:
                    parts.append(int(part))
                except ValueError:
                    parts.append(0)
            return parts
        
        try:
            parts1 = extract_numbers(version1)
            parts2 = extract_numbers(version2)
            
            # Pad shorter version with zeros
            max_len = max(len(parts1), len(parts2))
            parts1 += [0] * (max_len - len(parts1))
            parts2 += [0] * (max_len - len(parts2))
            
            # Compare parts
            for p1, p2 in zip(parts1, parts2):
                if p1 < p2:
                    return -1
                elif p1 > p2:
                    return 1
            
            return 0
        except Exception as e:
            self.logger.warning(f"Error comparing versions {version1} and {version2}: {e}")
            return 0
