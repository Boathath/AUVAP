import pytest
import argparse
from pathlib import Path
from src.cli.arg_parser import ArgumentParser

class TestArgumentParser:
    
    @pytest.fixture
    def parser(self):
        return ArgumentParser()
    
    def test_required_args(self, parser):
        """Test that scan file is required"""
        with pytest.raises(SystemExit):
            parser.parse_args([])
            
    def test_valid_scan_file(self, parser, tmp_path):
        """Test valid scan file argument"""
        scan_file = tmp_path / "scan.xml"
        scan_file.touch()
        
        args = parser.parse_args(['--scan', str(scan_file)])
        assert args.scan == scan_file
        assert args.preview is True  # Default action
        
    def test_missing_scan_file(self, parser):
        """Test missing scan file raises error"""
        with pytest.raises(FileNotFoundError):
            parser.parse_args(['--scan', 'nonexistent.xml'])
            
    def test_actions_mutually_exclusive(self, parser, tmp_path):
        """Test that actions are mutually exclusive"""
        scan_file = tmp_path / "scan.xml"
        scan_file.touch()
        
        with pytest.raises(SystemExit):
            parser.parse_args(['--scan', str(scan_file), '--preview', '--interactive'])
            
    def test_port_validation(self, parser, tmp_path):
        """Test port validation"""
        scan_file = tmp_path / "scan.xml"
        scan_file.touch()
        
        # Valid ports
        args = parser.parse_args(['--scan', str(scan_file), '--port', '80'])
        assert args.port == '80'
        
        args = parser.parse_args(['--scan', str(scan_file), '--port', '8080-8090'])
        assert args.port == '8080-8090'
        
        # Invalid ports
        with pytest.raises(ValueError):
            parser.parse_args(['--scan', str(scan_file), '--port', '70000'])
            
        with pytest.raises(ValueError):
            parser.parse_args(['--scan', str(scan_file), '--port', 'abc'])
            
    def test_cve_validation(self, parser, tmp_path):
        """Test CVE ID validation"""
        scan_file = tmp_path / "scan.xml"
        scan_file.touch()
        
        # Valid CVEs
        args = parser.parse_args(['--scan', str(scan_file), '--cve', 'CVE-2023-1234,CVE-2021-5678'])
        assert args.cve == 'CVE-2023-1234,CVE-2021-5678'
        
        # Invalid CVE
        with pytest.raises(ValueError):
            parser.parse_args(['--scan', str(scan_file), '--cve', 'INVALID-ID'])
            
    def test_confidence_validation(self, parser, tmp_path):
        """Test confidence score validation"""
        scan_file = tmp_path / "scan.xml"
        scan_file.touch()
        
        # Valid confidence
        args = parser.parse_args(['--scan', str(scan_file), '--min-confidence', '50'])
        assert args.min_confidence == 50
        
        # Invalid confidence
        with pytest.raises(ValueError):
            parser.parse_args(['--scan', str(scan_file), '--min-confidence', '101'])
            
        with pytest.raises(ValueError):
            parser.parse_args(['--scan', str(scan_file), '--min-confidence', '-1'])
