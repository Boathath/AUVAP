import subprocess
import time
import logging
from typing import Optional, List, Dict
from src.tools.base import Tool, ToolResult

class NmapTool(Tool):
    """Nmap scanner wrapper with NSE support"""
    
    def __init__(self, timeout: int = 30):
        super().__init__(name="nmap_scan", description="Nmap network scanner with NSE script support")
        self.timeout = timeout
        self.logger = logging.getLogger(__name__)
        
        # Common NSE script categories
        self.nse_categories = {
            'vuln': ['vuln'],
            'exploit': ['exploit'],
            'auth': ['auth'],
            'brute': ['brute'],
            'discovery': ['discovery'],
            'safe': ['safe'],
            'external': ['external'],
            'intrusive': ['intrusive']
        }
        
        # Popular NSE scripts for vulnerability scanning
        self.popular_scripts = [
            'vulners',
            'vulscan', 
            'http-vuln-cve',
            'http-vuln-cve2017-5638',
            'smb-vuln-ms17-010',
            'smb-vuln-ms08-067',
            'ssl-enum-ciphers',
            'http-title',
            'http-server-header',
            'http-methods',
            'ftp-anon',
            'ssh-hostkey',
            'ssh-auth-methods',
            'mysql-info',
            'postgresql-info'
        ]
    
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
        """Build NSE script argument string"""
        script_list = []
        
        # Add specific scripts
        if scripts:
            # Sanitize scripts to fix common hallucinations
            for script in scripts:
                if script == 'ssl_version':
                    # Map ssl_version to ssl-enum-ciphers if not already present
                    if 'ssl-enum-ciphers' not in scripts and 'ssl-enum-ciphers' not in script_list:
                        script_list.append('ssl-enum-ciphers')
                    continue
                script_list.append(script)
        
        # Add category-based scripts
        if categories:
            for category in categories:
                if category in self.nse_categories:
                    script_list.extend(self.nse_categories[category])
        
        # Default to popular scripts if nothing specified
        if not script_list:
            script_list = ['vulners', 'vulscan']
        
        # Remove duplicates
        return ','.join(list(set(script_list)))
    
    def get_available_scripts(self) -> Dict[str, List[str]]:
        """Get available NSE scripts and categories"""
        return {
            'categories': list(self.nse_categories.keys()),
            'popular_scripts': self.popular_scripts
        }
    
    def suggest_scripts_for_service(self, service: str, port: str) -> List[str]:
        """Suggest NSE scripts based on service and port"""
        service = service.lower()
        port_num = int(port) if port and port.isdigit() else 0
        
        suggestions = []
        
        # Service-specific suggestions
        if service in ['http', 'https', 'http-proxy', 'http-alt']:
            suggestions.extend([
                'http-vuln-cve',
                'http-title',
                'http-server-header',
                'http-methods',
                'http-enum'
            ])
        elif service in ['smb', 'microsoft-ds', 'netbios-ssn']:
            suggestions.extend([
                'smb-vuln-ms17-010',
                'smb-vuln-ms08-067',
                'smb-enum-shares'
            ])
        elif service == 'ssh':
            suggestions.extend([
                'ssh-hostkey',
                'ssh-auth-methods',
                'ssh-vuln-cve'
            ])
        elif service == 'ftp':
            suggestions.extend([
                'ftp-anon',
                'ftp-vuln-cve'
            ])
        elif service == 'mysql':
            suggestions.extend(['mysql-info', 'mysql-vuln-cve'])
        elif service == 'postgresql':
            suggestions.extend(['postgresql-info', 'postgresql-vuln-cve'])
        
        # Port-based suggestions
        if port_num in [80, 443, 8080, 8443]:
            if 'http-vuln-cve' not in suggestions:
                suggestions.append('http-vuln-cve')
        elif port_num in [445, 139]:
            if 'smb-vuln-ms17-010' not in suggestions:
                suggestions.append('smb-vuln-ms17-010')
        
        # Always include vulnerability scanning
        if 'vulners' not in suggestions:
            suggestions.append('vulners')
        
        return suggestions
