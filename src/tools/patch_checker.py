import paramiko
import time
import logging
from typing import Optional
from src.tools.base import Tool, ToolResult

class PatchCheckerTool(Tool):
    """SSH/WinRM patch verification tool"""
    
    def __init__(self, timeout: int = 30):
        super().__init__(name="patch_check", description="Patch verification tool")
        self.timeout = timeout
        self.logger = logging.getLogger(__name__)
    
    def execute(self, **kwargs) -> ToolResult:
        """
        Check if patch is installed on target
        
        Params:
            target: IP address
            package: Package name to check
            os: 'linux' or 'windows'
            username: SSH/WinRM username
            password: SSH/WinRM password
        
        Returns:
            ToolResult with installed version or "not installed"
        """
        start_time = time.time()
        params = kwargs
        
        if not self.validate_params(**params):
            return ToolResult(
                success=False,
                output="",
                error="Invalid params: target, package, os, username, password required",
                metadata={
                    "execution_time": 0,
                    "tool_name": "patch_check"
                }
            )
        
        target = params['target']
        package = params['package']
        os_type = params['os']
        username = params['username']
        password = params['password']
        
        if os_type == 'linux':
            return self._check_linux_package(target, package, username, password, start_time)
        elif os_type == 'windows':
            return self._check_windows_package(target, package, username, password, start_time)
        else:
            return ToolResult(
                success=False,
                output="",
                error=f"Unsupported OS type: {os_type}",
                metadata={
                    "execution_time": time.time() - start_time,
                    "tool_name": "patch_check"
                }
            )
    
    def _check_linux_package(self, target: str, package: str, 
                            username: str, password: str, start_time: float) -> ToolResult:
        """Check package on Linux via SSH"""
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            ssh.connect(
                target,
                username=username,
                password=password,
                timeout=self.timeout
            )
            
            # Try dpkg first (Debian/Ubuntu)
            stdin, stdout, stderr = ssh.exec_command(f"dpkg -l | grep {package}")
            dpkg_output = stdout.read().decode()
            
            if dpkg_output:
                version_line = dpkg_output.strip().split('\n')[0]
                ssh.close()
                return ToolResult(
                    success=True,
                    output=f"Package installed: {version_line}",
                    error=None,
                    metadata={
                        "execution_time": time.time() - start_time,
                        "tool_name": "patch_check"
                    }
                )
            
            # Try rpm (RHEL/CentOS)
            stdin, stdout, stderr = ssh.exec_command(f"rpm -qa | grep {package}")
            rpm_output = stdout.read().decode()
            
            ssh.close()
            
            if rpm_output:
                return ToolResult(
                    success=True,
                    output=f"Package installed: {rpm_output.strip()}",
                    error=None,
                    metadata={
                        "execution_time": time.time() - start_time,
                        "tool_name": "patch_check"
                    }
                )
            else:
                return ToolResult(
                    success=True,
                    output="Package not installed",
                    error=None,
                    metadata={
                        "execution_time": time.time() - start_time,
                        "tool_name": "patch_check"
                    }
                )
        
        except Exception as e:
            return ToolResult(
                success=False,
                output="",
                error=str(e),
                metadata={
                    "execution_time": time.time() - start_time,
                    "tool_name": "patch_check"
                }
            )
    
    def _check_windows_package(self, target: str, package: str,
                              username: str, password: str, start_time: float) -> ToolResult:
        """Check package on Windows via WinRM"""
        # TODO: Implement WinRM-based package checking
        # For now, return not implemented
        return ToolResult(
            success=False,
            output="",
            error="Windows patch checking not yet implemented",
            metadata={
                "execution_time": time.time() - start_time,
                "tool_name": "patch_check"
            }
        )
    
    def validate_params(self, **kwargs) -> bool:
        """Validate required parameters"""
        params = kwargs
        required = ['target', 'package', 'os', 'username', 'password']
        return all(param in params for param in required)
