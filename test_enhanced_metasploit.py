#!/usr/bin/env python3
"""
Test script to demonstrate enhanced Metasploit output capture
"""

import sys
sys.path.append('/home/jay/Auvap/AUVAP_LLM')

from src.tools.metasploit_tool_enhanced import MetasploitToolEnhanced

def test_enhanced_analysis():
    """Test the enhanced output analysis with different failure scenarios"""
    
    tool = MetasploitToolEnhanced()
    
    test_cases = [
        {
            'name': 'SSH Connection Refused',
            'output': '[-] SSH connection refused to 192.168.1.100:22',
            'sessions': 0
        },
        {
            'name': 'SSH Password Required',
            'output': '[*] SSH service detected, password authentication required',
            'sessions': 0
        },
        {
            'name': 'Authentication Failed',
            'output': '[-] Authentication failed: invalid credentials',
            'sessions': 0
        },
        {
            'name': 'Port Closed',
            'output': '[-] Port 22 is closed on target',
            'sessions': 0
        },
        {
            'name': 'Timeout',
            'output': '[-] Connection timed out after 30 seconds',
            'sessions': 0
        },
        {
            'name': 'Successful Exploit',
            'output': '[+] Session 1 opened (meterpreter)',
            'sessions': 1
        }
    ]
    
    print("🧪 Enhanced Metasploit Output Analysis Test\n")
    print("=" * 60)
    
    for i, test in enumerate(test_cases, 1):
        print(f"\n{i}. {test['name']}")
        print(f"Input: {test['output']}")
        print("Analysis:")
        analysis = tool._analyze_exploit_output(test['output'], test['sessions'])
        print(analysis)
        print("-" * 40)

if __name__ == "__main__":
    test_enhanced_analysis()