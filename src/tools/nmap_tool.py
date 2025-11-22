import subprocess
import time
import logging
from typing import Optional
from src.tools.base import Tool, ToolResult

class NmapTool(Tool):
    """Nmap scanner wrapper"""
    
    def __init__(self, timeout: int = 30):
        super().__init__(name="nmap_scan", description="Nmap network scanner")
        self.timeout = timeout
        self.logger = logging.getLogger(__name__)
    
    def execute(self, **kwargs) -> ToolResult:
        """
        Execute nmap scan
        
        Params:
            target: IP address
            port: Port number or range
            scan_type: 'version' (default), 'vuln', 'default'
        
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
        
        # Build nmap command
        if scan_type == 'version':
            cmd = ['nmap', '-sV', '-p', str(port), target]
        elif scan_type == 'vuln':
            cmd = ['nmap', '--script', 'vuln', '-p', str(port), target]
        else:
            cmd = ['nmap', '-p', str(port), target]
        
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
        return 'target' in params and 'port' in params
