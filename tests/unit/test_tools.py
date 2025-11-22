import pytest
from unittest.mock import MagicMock, patch
from src.tools.nmap_tool import NmapTool
from src.tools.metasploit_tool import MetasploitTool
from src.tools.patch_checker import PatchCheckerTool
from src.tools.tool_executor import ToolExecutor
from src.config.config_manager import ConfigManager

@pytest.fixture
def mock_config_manager():
    config = MagicMock(spec=ConfigManager)
    config.is_target_authorized.return_value = True
    return config

def test_nmap_tool_execute():
    """Test nmap tool execution (with mock subprocess)"""
    tool = NmapTool()
    
    with patch('subprocess.run') as mock_run:
        mock_run.return_value.returncode = 0
        mock_run.return_value.stdout = "Nmap scan report for localhost"
        mock_run.return_value.stderr = ""
        
        result = tool.execute(target='127.0.0.1', port=80)
        
        assert result.success
        assert "Nmap scan report" in result.output
        assert result.metadata is not None
        assert result.metadata['tool_name'] == 'nmap_scan'
        mock_run.assert_called_once()

def test_metasploit_tool_connect():
    """Test Metasploit RPC connection (with mock)"""
    tool = MetasploitTool()
    
    with patch('src.tools.metasploit_tool.MsfRpcClient') as mock_client:
        # Mock successful connection
        mock_client.return_value = MagicMock()
        
        # We need to mock the client usage in execute or check_module
        # Let's test check_module which calls _connect
        assert tool.check_module('exploit/unix/ftp/vsftpd_234_backdoor')
        
        mock_client.assert_called_once()

def test_patch_checker_linux():
    """Test Linux patch checking (with mock SSH)"""
    tool = PatchCheckerTool()
    
    with patch('paramiko.SSHClient') as mock_ssh_cls:
        mock_ssh = mock_ssh_cls.return_value
        mock_ssh.exec_command.return_value = (None, MagicMock(), MagicMock())
        mock_ssh.exec_command.return_value[1].read.return_value = b"ii  openssl  1.1.1f-1ubuntu2  amd64"
        
        result = tool.execute(
            target='192.168.1.10',
            package='openssl',
            os='linux',
            username='user',
            password='password'
        )
        
        assert result.success
        assert "Package installed" in result.output
        mock_ssh.connect.assert_called_once()

def test_tool_executor_safety_check(mock_config_manager):
    """Test tool executor blocks unauthorized targets"""
    # Setup config to deny target
    mock_config_manager.get_safety_config.return_value = {
        'authorized_targets': [],
        'max_exploits_per_hour': 10
    }
    
    executor = ToolExecutor(mock_config_manager)
    
    from src.models.cve_candidate import CVECandidate
    cve = CVECandidate("CVE-2023-1234", "10.0.0.1", "80", "http")
    
    result = executor.execute_tool(
        'nmap_scan',
        {'target': '10.0.0.1', 'port': 80},
        cve=cve
    )
    
    assert not result.success
    assert result.error is not None
    assert "not in authorized list" in result.error

def test_tool_executor_execute(mock_config_manager):
    """Test tool executor runs authorized tools"""
    # Setup config to allow target
    mock_config_manager.get_safety_config.return_value = {
        'authorized_targets': ['192.168.1.10'],
        'max_exploits_per_hour': 10
    }
    
    executor = ToolExecutor(mock_config_manager)
    
    from src.models.cve_candidate import CVECandidate
    cve = CVECandidate("CVE-2023-1234", "192.168.1.10", "80", "http")
    
    # Mock the actual tool execution to avoid real calls
    with patch.object(NmapTool, 'execute') as mock_execute:
        from src.tools.base import ToolResult
        mock_execute.return_value = ToolResult(
            success=True, 
            output="test output", 
            error=None,
            metadata={'execution_time': 1.0}
        )
        
        result = executor.execute_tool(
            'nmap_scan',
            {'target': '192.168.1.10', 'port': 80},
            cve=cve
        )
        
        assert result.success
        mock_execute.assert_called_once()
