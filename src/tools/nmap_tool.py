import subprocess
import time
import logging
import os
from pathlib import Path
from typing import Optional, List, Dict, Set
from src.tools.base import Tool, ToolResult

class NmapTool(Tool):
    """Nmap scanner wrapper with NSE support"""
    
    # Default NSE script directories
    NSE_SCRIPT_PATHS = [
        "/usr/share/nmap/scripts",
        "/usr/local/share/nmap/scripts",
        "/opt/homebrew/share/nmap/scripts",  # macOS Homebrew
    ]
    
    def __init__(self, timeout: int = 30):
        super().__init__(name="nmap_scan", description="Nmap network scanner with NSE script support")
        self.timeout = timeout
        self.logger = logging.getLogger(__name__)
        
        # Cache of available scripts (discovered dynamically)
        self._available_scripts: Optional[Set[str]] = None
        
        # NSE categories - these are built-in to nmap and always work
        self.nse_categories = {
            'vuln', 'exploit', 'auth', 'brute', 'discovery',
            'safe', 'external', 'intrusive', 'default', 'version'
        }
        
        # CVE-specific scripts that definitely exist in nmap
        # Only include scripts with dedicated CVE implementations
        self.cve_script_map = {
            'CVE-2017-0144': 'smb-vuln-ms17-010',  # EternalBlue
            'CVE-2008-4250': 'smb-vuln-ms08-067',  # Conficker
            'CVE-2017-5638': 'http-vuln-cve2017-5638',  # Struts2
            'CVE-2014-6271': 'http-shellshock',  # Shellshock
            'CVE-2014-0160': 'ssl-heartbleed',  # Heartbleed
            'CVE-2014-3566': 'ssl-poodle',  # POODLE
            'CVE-2012-0002': 'rdp-vuln-ms12-020',  # RDP
            'CVE-2015-4000': 'ssl-dh-params',  # Logjam
        }
    
    def execute(self, **kwargs) -> ToolResult:
        """
        Execute nmap scan with NSE support
        
        Params:
            target: IP address
            port: Port number or range
            scan_type: 'version' (default), 'vuln', 'default', 'nse'
            nse_scripts: List of NSE scripts to run
            nse_categories: List of NSE categories to run
            output_format: 'normal' (default), 'xml', 'json'
        
        Returns:
            ToolResult with scan output
        """
        start_time = time.time()
        params = kwargs
        
        # Validate params
        if not self.validate_params(**params):
            return ToolResult(
                success=False,
                output="",
                error="Invalid parameters: target and port required",
                metadata={
                    "execution_time": 0,
                    "tool_name": "nmap_scan"
                }
            )
        
        target = params['target']
        port = params['port']
        scan_type = params.get('scan_type', 'version')
        nse_scripts = params.get('nse_scripts', [])
        nse_categories = params.get('nse_categories', [])
        output_format = params.get('output_format', 'normal')
        
        # Build nmap command
        cmd = ['nmap']
        
        # Add output format options
        if output_format == 'xml':
            cmd.extend(['-oX', '-'])
        elif output_format == 'json':
            cmd.extend(['-oJ', '-'])
        
        # Add version detection
        if scan_type in ['version', 'vuln', 'nse']:
            cmd.append('-sV')
        
        # Add NSE scripts
        if scan_type == 'vuln':
            cmd.extend(['--script', 'vuln'])
        elif scan_type == 'nse':
            script_args = self._build_nse_script_args(nse_scripts, nse_categories)
            if script_args:
                cmd.extend(['--script', script_args])
        
        # Add port specification
        cmd.extend(['-p', str(port), target])
        
        self.logger.info(f"Executing: {' '.join(cmd)}")
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout
            )
            
            execution_time = time.time() - start_time
            
            if result.returncode == 0:
                return ToolResult(
                    success=True,
                    output=result.stdout,
                    error=None,
                    metadata={
                        "execution_time": execution_time,
                        "tool_name": "nmap_scan"
                    }
                )
            else:
                return ToolResult(
                    success=False,
                    output=result.stdout,
                    error=result.stderr,
                    metadata={
                        "execution_time": execution_time,
                        "tool_name": "nmap_scan"
                    }
                )
        
        except subprocess.TimeoutExpired:
            return ToolResult(
                success=False,
                output="",
                error=f"Nmap scan timed out after {self.timeout}s",
                metadata={
                    "execution_time": self.timeout,
                    "tool_name": "nmap_scan"
                }
            )
        
        except Exception as e:
            return ToolResult(
                success=False,
                output="",
                error=str(e),
                metadata={
                    "execution_time": time.time() - start_time,
                    "tool_name": "nmap_scan"
                }
            )
    
    def validate_params(self, **kwargs) -> bool:
        """Validate required parameters"""
        params = kwargs
        if 'target' not in params or 'port' not in params:
            return False
        
        # Validate NSE scripts if provided
        nse_scripts = params.get('nse_scripts', [])
        if nse_scripts and not isinstance(nse_scripts, list):
            return False
        
        # Validate NSE categories if provided
        nse_categories = params.get('nse_categories', [])
        if nse_categories and not isinstance(nse_categories, list):
            return False
        
        return True
    
    def _build_nse_script_args(self, scripts: List[str], categories: List[str]) -> str:
        """Build NSE script argument string with dynamic validation."""
        script_list = []
        
        # Script name corrections for common LLM hallucinations
        script_corrections = {
            'ssl_version': 'ssl-enum-ciphers',
            'http-vuln-cve': 'vuln',  # Use vuln category instead
            'ssh-vuln-cve': 'vuln',
            'ftp-vuln-cve': 'vuln',
            'mysql-vuln-cve': 'vuln',
            'postgresql-vuln-cve': 'vuln',
            'postgresql-info': 'pgsql-brute',
            'vnc-vuln-auth-bypass': 'realvnc-auth-bypass',
        }
        
        # Add categories first (these always work)
        if categories:
            for category in categories:
                if category in self.nse_categories and category not in script_list:
                    script_list.append(category)
        
        # Add specific scripts with validation
        if scripts:
            for script in scripts:
                # Apply corrections for known bad script names
                if script in script_corrections:
                    corrected = script_corrections[script]
                    self.logger.debug(f"Correcting script {script} -> {corrected}")
                    script = corrected
                
                # Validate script exists (or is a category)
                if not self._validate_script(script):
                    self.logger.warning(f"Skipping unavailable NSE script: {script}")
                    continue
                
                if script not in script_list:
                    script_list.append(script)
        
        # Default: use vulners for CVE detection + vuln category
        if not script_list:
            script_list = ['vulners']
        
        return ','.join(script_list)
    
    def get_available_scripts(self) -> Dict[str, List[str]]:
        """Get available NSE scripts and categories"""
        return {
            'categories': list(self.nse_categories),
            'installed_scripts': list(self._discover_available_scripts())
        }
    
    def _discover_available_scripts(self) -> Set[str]:
        """Dynamically discover available NSE scripts on the system."""
        if self._available_scripts is not None:
            return self._available_scripts
        
        scripts = set()
        
        for script_path in self.NSE_SCRIPT_PATHS:
            path = Path(script_path)
            if path.exists():
                for script_file in path.glob("*.nse"):
                    # Strip .nse extension to get script name
                    scripts.add(script_file.stem)
                break  # Use first valid path
        
        if not scripts:
            # Fallback: try to get scripts from nmap itself
            try:
                result = subprocess.run(
                    ["nmap", "--script-help", "default"],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                # This at least confirms nmap is working
                self.logger.debug("NSE scripts directory not found, using category-based approach")
            except Exception as e:
                self.logger.warning(f"Could not discover NSE scripts: {e}")
        
        self._available_scripts = scripts
        self.logger.debug(f"Discovered {len(scripts)} NSE scripts")
        return scripts
    
    def _validate_script(self, script: str) -> bool:
        """Check if a script exists on the system."""
        # Categories are always valid
        if script in self.nse_categories:
            return True
        
        available = self._discover_available_scripts()
        if available:
            return script in available
        
        # If we can't discover scripts, allow it and let nmap validate
        return True
    
    def get_script_for_cve(self, cve_id: str) -> Optional[str]:
        """Get the specific NSE script for a CVE if one exists."""
        script = self.cve_script_map.get(cve_id.upper())
        if script and self._validate_script(script):
            return script
        return None
    
    def suggest_scripts_for_service(self, service: str, port: str) -> List[str]:
        """Suggest NSE scripts based on service and port.
        
        Uses dynamic validation to only return scripts that exist on the system.
        Falls back to 'vuln' category if specific scripts aren't available.
        """
        service = service.lower()
        port_num = int(port) if port and port.isdigit() else 0
        
        # Service-specific script candidates
        service_scripts: Dict[str, List[str]] = {
            'http': ['http-title', 'http-server-header', 'http-methods', 'http-shellshock'],
            'https': ['http-title', 'http-server-header', 'ssl-enum-ciphers', 'ssl-heartbleed'],
            'smb': ['smb-vuln-ms17-010', 'smb-vuln-ms08-067', 'smb-os-discovery'],
            'ssh': ['ssh-hostkey', 'ssh-auth-methods', 'ssh2-enum-algos'],
            'ftp': ['ftp-anon', 'ftp-syst'],
            'mysql': ['mysql-info'],
            'postgresql': [],  # No reliable scripts, use vuln category
            'rdp': ['rdp-vuln-ms12-020'],
        }
        
        # Map service aliases
        service_aliases = {
            'http-proxy': 'http', 'http-alt': 'http',
            'microsoft-ds': 'smb', 'netbios-ssn': 'smb',
        }
        service = service_aliases.get(service, service)
        
        candidates = service_scripts.get(service, [])
        
        # Add SSL scripts for secure ports
        if port_num in [443, 8443, 993, 995, 465]:
            candidates.extend(['ssl-enum-ciphers', 'ssl-heartbleed', 'ssl-poodle'])
        
        # Validate each script exists, filter to only valid ones
        suggestions = [s for s in candidates if self._validate_script(s)]
        
        # Always include vulners for automatic CVE detection
        if self._validate_script('vulners'):
            suggestions.append('vulners')
        
        # If no specific scripts available, fall back to vuln category
        if not suggestions:
            suggestions = ['vuln']
        
        # Remove duplicates while preserving order
        seen = set()
        return [s for s in suggestions if not (s in seen or seen.add(s))]
