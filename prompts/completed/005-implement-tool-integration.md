# Phase 5: Tool Integration

<objective>
Implement secure tool execution wrappers for Nmap, Metasploit, and SSH/WinRM patch checking. This phase enables automated exploitation and verification through real security tools.

This is Phase 5 of 10, building on LLM integration from Phase 4.
</objective>

<context>
The system needs to execute real security tools based on LLM-generated plans:
- **Nmap**: Service version detection and vulnerability scanning
- **Metasploit**: Exploitation framework via RPC API
- **SSH/WinRM**: Remote patch verification on target systems

All tool execution must respect safety constraints defined in config.

The project is located at `/home/jay/Auvap/AUVAP_LLM/`.
</context>

<requirements>
## 1. Directory Structure

```
src/
└── tools/
    ├── __init__.py
    ├── base.py (already exists from Phase 1)
    ├── nmap_tool.py
    ├── metasploit_tool.py
    ├── patch_checker.py
    └── tool_executor.py
```

## 2. Tool Implementations

### Nmap Tool (src/tools/nmap_tool.py)

```python
import subprocess
from typing import Optional
from src.tools.base import Tool, ToolResult

class NmapTool(Tool):
    """Nmap scanner wrapper"""
    
    def __init__(self, timeout: int = 30):
        self.timeout = timeout
        self.logger = logging.getLogger(__name__)
    
    def execute(self, params: dict) -> ToolResult:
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
        
        # Validate params
        if not self.validate_params(params):
            return ToolResult(
                success=False,
                output="",
                error="Invalid parameters: target and port required",
                execution_time=0,
                tool_name="nmap_scan"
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
                    execution_time=execution_time,
                    tool_name="nmap_scan"
                )
            else:
                return ToolResult(
                    success=False,
                    output=result.stdout,
                    error=result.stderr,
                    execution_time=execution_time,
                    tool_name="nmap_scan"
                )
        
        except subprocess.TimeoutExpired:
            return ToolResult(
                success=False,
                output="",
                error=f"Nmap scan timed out after {self.timeout}s",
                execution_time=self.timeout,
                tool_name="nmap_scan"
            )
        
        except Exception as e:
            return ToolResult(
                success=False,
                output="",
                error=str(e),
                execution_time=time.time() - start_time,
                tool_name="nmap_scan"
            )
    
    def validate_params(self, params: dict) -> bool:
        """Validate required parameters"""
        return 'target' in params and 'port' in params
```

### Metasploit Tool (src/tools/metasploit_tool.py)

```python
from pymetasploit3.msfrpc import MsfRpcClient
import time

class MetasploitTool(Tool):
    """Metasploit framework RPC wrapper"""
    
    def __init__(self, rpc_host: str = '127.0.0.1', rpc_port: int = 55553,
                 rpc_password: str = 'msf', timeout: int = 60):
        self.rpc_host = rpc_host
        self.rpc_port = rpc_port
        self.rpc_password = rpc_password
        self.timeout = timeout
        self.client = None
        self.logger = logging.getLogger(__name__)
    
    def _connect(self):
        """Establish RPC connection"""
        if self.client is None:
            try:
                self.client = MsfRpcClient(
                    self.rpc_password,
                    server=self.rpc_host,
                    port=self.rpc_port
                )
                self.logger.info("Connected to Metasploit RPC")
            except Exception as e:
                self.logger.error(f"Failed to connect to Metasploit: {e}")
                raise
    
    def execute(self, params: dict) -> ToolResult:
        """
        Execute Metasploit exploit
        
        Params:
            module: Exploit module path (e.g., exploit/multi/http/struts2_content_type_ognl)
            target: Target IP
            port: Target port
            payload: Payload to use (optional, defaults to generic/shell_reverse_tcp)
            lhost: Local host for reverse shell (optional)
            lport: Local port for reverse shell (optional)
        
        Returns:
            ToolResult with session info or error
        """
        start_time = time.time()
        
        if not self.validate_params(params):
            return ToolResult(
                success=False,
                output="",
                error="Invalid parameters: module, target, port required",
                execution_time=0,
                tool_name="metasploit_exploit"
            )
        
        try:
            self._connect()
            
            module_path = params['module']
            target = params['target']
            port = params['port']
            payload = params.get('payload', 'generic/shell_reverse_tcp')
            
            # Load exploit module
            exploit = self.client.modules.use('exploit', module_path)
            
            # Set required options
            exploit['RHOSTS'] = target
            exploit['RPORT'] = int(port)
            exploit['PAYLOAD'] = payload
            
            # Set payload options
            if 'lhost' in params:
                exploit['LHOST'] = params['lhost']
            if 'lport' in params:
                exploit['LPORT'] = params['lport']
            
            self.logger.info(f"Executing exploit: {module_path} against {target}:{port}")
            
            # Execute exploit
            result = exploit.execute()
            
            # Wait for session establishment
            time.sleep(10)
            
            # Check for sessions
            sessions = self.client.sessions.list
            session_count = len(sessions)
            
            execution_time = time.time() - start_time
            
            output = f"Exploit executed. Sessions: {session_count}\n"
            if session_count > 0:
                output += f"Session IDs: {list(sessions.keys())}\n"
            
            return ToolResult(
                success=session_count > 0,
                output=output,
                error=None if session_count > 0 else "No session established",
                execution_time=execution_time,
                tool_name="metasploit_exploit"
            )
        
        except Exception as e:
            self.logger.error(f"Metasploit exploit failed: {e}")
            return ToolResult(
                success=False,
                output="",
                error=str(e),
                execution_time=time.time() - start_time,
                tool_name="metasploit_exploit"
            )
    
    def validate_params(self, params: dict) -> bool:
        """Validate required parameters"""
        required = ['module', 'target', 'port']
        return all(param in params for param in required)
    
    def check_module(self, module_path: str) -> bool:
        """Check if module exists (for dry-run validation)"""
        try:
            self._connect()
            # Try to load module
            self.client.modules.use('exploit', module_path)
            return True
        except:
            return False
```

### Patch Checker Tool (src/tools/patch_checker.py)

```python
import paramiko
from typing import Optional

class PatchCheckerTool(Tool):
    """SSH/WinRM patch verification tool"""
    
    def __init__(self, timeout: int = 30):
        self.timeout = timeout
        self.logger = logging.getLogger(__name__)
    
    def execute(self, params: dict) -> ToolResult:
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
        
        if not self.validate_params(params):
            return ToolResult(
                success=False,
                output="",
                error="Invalid params: target, package, os, username, password required",
                execution_time=0,
                tool_name="patch_check"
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
                execution_time=time.time() - start_time,
                tool_name="patch_check"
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
                    execution_time=time.time() - start_time,
                    tool_name="patch_check"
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
                    execution_time=time.time() - start_time,
                    tool_name="patch_check"
                )
            else:
                return ToolResult(
                    success=True,
                    output="Package not installed",
                    error=None,
                    execution_time=time.time() - start_time,
                    tool_name="patch_check"
                )
        
        except Exception as e:
            return ToolResult(
                success=False,
                output="",
                error=str(e),
                execution_time=time.time() - start_time,
                tool_name="patch_check"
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
            execution_time=time.time() - start_time,
            tool_name="patch_check"
        )
    
    def validate_params(self, params: dict) -> bool:
        """Validate required parameters"""
        required = ['target', 'package', 'os', 'username', 'password']
        return all(param in params for param in required)
```

### Tool Executor (src/tools/tool_executor.py)

```python
class ToolExecutor:
    """Central tool execution coordinator with safety checks"""
    
    def __init__(self, config_manager: ConfigManager):
        self.config = config_manager
        self.logger = logging.getLogger(__name__)
        
        # Initialize tools
        self.tools = {
            'nmap_scan': NmapTool(),
            'metasploit_exploit': MetasploitTool(),
            'patch_check': PatchCheckerTool()
        }
    
    def execute_tool(self, tool_name: str, params: dict, 
                     authorized: bool = False) -> ToolResult:
        """
        Execute tool with safety checks
        
        Args:
            tool_name: Name of tool to execute
            params: Tool parameters
            authorized: Whether execution is pre-authorized (from safety governor)
        
        Returns:
            ToolResult
        """
        # Verify tool exists
        if tool_name not in self.tools:
            return ToolResult(
                success=False,
                output="",
                error=f"Unknown tool: {tool_name}",
                execution_time=0,
                tool_name=tool_name
            )
        
        # Safety check (if not pre-authorized)
        if not authorized:
            target = params.get('target')
            if target and not self._is_authorized_target(target):
                return ToolResult(
                    success=False,
                    output="",
                    error=f"Unauthorized target: {target}",
                    execution_time=0,
                    tool_name=tool_name
                )
        
        # Get tool instance
        tool = self.tools[tool_name]
        
        # Execute
        self.logger.info(f"Executing tool: {tool_name}")
        result = tool.execute(params)
        
        # Log result
        self.logger.info(f"Tool {tool_name} completed: success={result.success}, time={result.execution_time:.2f}s")
        
        return result
    
    def _is_authorized_target(self, target: str) -> bool:
        """Check if target is in authorized list"""
        authorized_targets = self.config.get_safety_config().get('authorized_targets', [])
        return target in authorized_targets
    
    def get_available_tools(self) -> List[str]:
        """Return list of available tool names"""
        return list(self.tools.keys())
```

## 3. Testing

Create `tests/test_tools.py`:

```python
def test_nmap_tool_execute():
    """Test nmap tool execution (with mock subprocess)"""
    
def test_metasploit_tool_connect():
    """Test Metasploit RPC connection (with mock)"""
    
def test_patch_checker_linux():
    """Test Linux patch checking (with mock SSH)"""
    
def test_tool_executor_safety_check():
    """Test tool executor blocks unauthorized targets"""
    
def test_tool_executor_execute():
    """Test tool executor runs authorized tools"""
```

</requirements>

<implementation>
1. Implement NmapTool with subprocess execution
2. Implement MetasploitTool with pymetasploit3 RPC
3. Implement PatchCheckerTool with paramiko SSH
4. Implement ToolExecutor with safety checks
5. Write comprehensive tests with mocks
6. Test against real targets (authorized VMs only)
</implementation>

<output>
Create these files in `/home/jay/Auvap/AUVAP_LLM/`:
- `./src/tools/nmap_tool.py`
- `./src/tools/metasploit_tool.py`
- `./src/tools/patch_checker.py`
- `./src/tools/tool_executor.py`
- Update `./src/tools/__init__.py` with exports
- `./tests/test_tools.py`
</output>

<verification>
1. **Nmap works**: Test with localhost scan
2. **Metasploit connects**: Test RPC connection
3. **SSH works**: Test patch checker with test VM
4. **Safety checks work**: Verify unauthorized target blocked
5. **Tests pass**: `pytest tests/test_tools.py -v`
</verification>

<success_criteria>
- [ ] NmapTool executes scans with timeout
- [ ] MetasploitTool connects to msfrpcd and executes exploits
- [ ] PatchCheckerTool checks Linux packages via SSH
- [ ] ToolExecutor validates targets against whitelist
- [ ] All tools return ToolResult with proper fields
- [ ] Error handling for timeouts, connection failures
- [ ] At least 8 test cases with mocks
- [ ] Integration test with real nmap (localhost)
</success_criteria>

<notes>
**Safety First**: Never execute tools against unauthorized targets. Always verify target is in config whitelist.

**Metasploit Setup**: Ensure msfrpcd is running: `msfrpcd -P msf -S -f -a 127.0.0.1 &`

**For AI Agent**: Tool integration is high-risk. Prioritize safety checks and proper error handling. Test thoroughly with mocks before real execution.
</notes>
