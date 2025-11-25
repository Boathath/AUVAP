import json
from datetime import datetime
from typing import List, Dict, Optional
from pathlib import Path

class JSONReporter:
    """Generate JSON format reports"""
    
    def generate(self, results: List[dict], summary: dict, output_path: Path):
        """Generate JSON report"""
        report = {
            "report_metadata": {
                "generated_at": datetime.now().isoformat(),
                "generator": "cve-pentest-cli v0.1.0",
                "model_used": summary.get('model', 'unknown')
            },
            "summary": {
                "total_cves_tested": summary['total_cves'],
                "exploited": summary['exploited'],
                "confirmed": summary['confirmed'],
                "false_positives": summary['false_positives'],
                "errors": summary['errors'],
                "rag_session_id": summary.get('rag_session')
            },
            "verified_vulnerabilities": self._get_verified_vulns(results),
            "false_positives": self._get_false_positives(results),
            "errors": self._get_errors(results),
            "detailed_results": results
        }
        
        with open(output_path, 'w') as f:
            json.dump(report, f, indent=2)
    
    def _get_verified_vulns(self, results: List[dict]) -> List[dict]:
        """Extract exploited/confirmed CVEs with enhanced details"""
        verified = []
        for r in results:
            if r['verdict'] in ['EXPLOITED', 'CONFIRMED']:
                enhanced_result = r.copy()
                
                # Add exploitation methodology details
                pentest_attempted = r.get('pentest_attempted', False)
                pentest_failures = r.get('pentest_failed_reasons', [])
                
                if r['verdict'] == 'EXPLOITED':
                    enhanced_result['exploitation_details'] = {
                        'status': 'Successfully Exploited',
                        'impact': 'Remote Code Execution or Privilege Escalation achieved',
                        'evidence_type': 'Direct exploitation proof',
                        'pentest_attempted': True,
                        'pentest_result': 'Exploit attempted and succeeded'
                    }
                elif r['verdict'] == 'CONFIRMED':
                    if pentest_attempted:
                        enhanced_result['exploitation_details'] = {
                            'status': 'Vulnerability Confirmed - Exploit Failed',
                            'impact': 'Vulnerability exists but exploit attempt failed',
                            'evidence_type': 'Vulnerability detected, exploit attempted but failed',
                            'pentest_attempted': True,
                            'pentest_result': 'Exploit attempted but failed',
                            'exploit_failure_reasons': pentest_failures
                        }
                    else:
                        enhanced_result['exploitation_details'] = {
                            'status': 'Vulnerability Confirmed - No Exploit Attempt',
                            'impact': 'Vulnerability exists but no exploit was attempted',
                            'evidence_type': 'Vulnerability detection only',
                            'pentest_attempted': False,
                            'pentest_result': 'No exploit attempt made - vulnerability check only'
                        }
                
                # Add methodology explanation - preserve existing or build dynamically
                # Key fix: Check if methodology already exists from cve_verifier
                # and respect the actual pentest_attempted status for escalation cases
                existing_methodology = r.get('methodology')
                
                if existing_methodology:
                    # Preserve existing methodology from cve_verifier but ensure
                    # exploit_attempt_details reflects actual pentest status
                    enhanced_result['methodology'] = existing_methodology.copy()
                    
                    # Update exploit_attempt_details to match actual pentest data
                    if 'exploit_attempt_details' in enhanced_result['methodology']:
                        enhanced_result['methodology']['exploit_attempt_details']['attempted'] = pentest_attempted
                        enhanced_result['methodology']['exploit_attempt_details']['succeeded'] = r['verdict'] == 'EXPLOITED'
                        
                        # Add failure details if pentest was attempted but failed
                        if pentest_attempted and r['verdict'] != 'EXPLOITED':
                            enhanced_result['methodology']['exploit_attempt_details']['failure_details'] = pentest_failures
                            # Update note to reflect escalation
                            if r.get('tool_used') == 'nmap_scan':
                                enhanced_result['methodology']['exploit_attempt_details']['note'] = (
                                    'Escalated to Metasploit after Nmap confirmation'
                                )
                else:
                    # Build methodology from scratch based on tool and pentest status
                    enhanced_result['methodology'] = self._build_methodology(
                        r.get('tool_used'),
                        r['verdict'],
                        pentest_attempted,
                        pentest_failures
                    )
                
                # Add verification metrics
                enhanced_result['verification_metrics'] = {
                    'timestamp': r.get('timestamp', 'Unknown'),
                    'execution_time_seconds': r.get('execution_time', 0),
                    'retry_attempts': r.get('retries', 0),
                    'performance_note': f"Completed in {r.get('execution_time', 0)} seconds" if r.get('execution_time', 0) > 0 else "Execution time not recorded",
                    'reliability_note': f"Required {r.get('retries', 0)} retry attempts" if r.get('retries', 0) > 0 else "No retries required"
                }
                
                verified.append(enhanced_result)
        
        return verified
    
    def _get_false_positives(self, results: List[dict]) -> List[dict]:
        """Extract false positives with detailed analysis"""
        false_positives = []
        for r in results:
            if r['verdict'] == 'FALSE_POSITIVE':
                enhanced_result = r.copy()
                
                # Add false positive analysis
                enhanced_result['false_positive_analysis'] = {
                    'reason': r.get('evidence', ['No reason provided'])[0],
                    'verification_process': self._get_verification_process(r.get('tool_used')),
                    'confidence_level': r.get('confidence', 0)
                }
                
                false_positives.append(enhanced_result)
        
        return false_positives
    
    def _get_verification_process(self, tool_used: Optional[str]) -> List[str]:
        """Get verification process description for tool"""
        if tool_used == 'metasploit_exploit':
            return [
                'Attempted exploitation with Metasploit framework',
                'No session or shell access obtained',
                'Target appears patched or not vulnerable'
            ]
        elif tool_used == 'nmap_scan':
            return [
                'Scanned with Nmap NSE vulnerability scripts',
                'No vulnerability indicators found',
                'Service version appears non-vulnerable'
            ]
        else:
            return [
                f'Verified using {tool_used or "unknown tool"}',
                'Vulnerability could not be confirmed'
            ]

    def _build_methodology(
        self,
        tool_used: Optional[str],
        verdict: str,
        pentest_attempted: bool,
        pentest_failures: List[str]
    ) -> dict:
        """
        Build methodology section dynamically based on tool and pentest status.
        
        This handles cases where methodology wasn't provided by cve_verifier,
        ensuring the report accurately reflects what actually happened during
        verification, including any escalation from detection to exploitation.
        
        Args:
            tool_used: The primary tool used (nmap_scan, metasploit_exploit, etc.)
            verdict: The verification verdict (EXPLOITED, CONFIRMED, etc.)
            pentest_attempted: Whether an exploitation attempt was made
            pentest_failures: List of failure reasons if exploit failed
            
        Returns:
            Methodology dict with method, process, and exploit_attempt_details
        """
        if tool_used == 'metasploit_exploit':
            if verdict == 'EXPLOITED':
                return {
                    'method': 'Metasploit Framework - Exploit Succeeded',
                    'process': [
                        'Selected appropriate Metasploit exploit module',
                        'Configured exploit parameters for target',
                        'Executed exploit payload',
                        'Successfully established session/shell access'
                    ],
                    'exploit_attempt_details': {
                        'attempted': True,
                        'succeeded': True,
                        'failure_details': []
                    }
                }
            elif pentest_attempted:
                return {
                    'method': 'Metasploit Framework - Exploit Attempted',
                    'process': [
                        'Selected appropriate Metasploit exploit module',
                        'Configured exploit parameters for target',
                        'Executed exploit payload',
                        'Exploit failed to achieve session/shell access'
                    ],
                    'exploit_attempt_details': {
                        'attempted': True,
                        'succeeded': False,
                        'failure_details': pentest_failures
                    }
                }
            else:
                return {
                    'method': 'Metasploit Framework - Vulnerability Check Only',
                    'process': [
                        'Selected appropriate Metasploit exploit module',
                        'Ran vulnerability check only',
                        'Did not attempt exploitation',
                        'Confirmed vulnerability exists'
                    ],
                    'exploit_attempt_details': {
                        'attempted': False,
                        'succeeded': False,
                        'note': 'No exploit attempt was made'
                    }
                }
        elif tool_used == 'nmap_scan':
            # Key fix: Handle escalation case where Nmap detected but MSF was used
            if pentest_attempted:
                return {
                    'method': 'Nmap Detection with Metasploit Escalation',
                    'process': [
                        'Ran Nmap with NSE vulnerability scripts',
                        'Vulnerability indicators detected',
                        'Escalated to Metasploit for exploitation attempt',
                        'Exploit attempted but failed to establish session'
                    ],
                    'exploit_attempt_details': {
                        'attempted': True,
                        'succeeded': verdict == 'EXPLOITED',
                        'note': 'Escalated to Metasploit after Nmap confirmation',
                        'failure_details': pentest_failures if verdict != 'EXPLOITED' else []
                    }
                }
            else:
                return {
                    'method': 'Nmap NSE Script Verification',
                    'process': [
                        'Ran Nmap with NSE vulnerability scripts',
                        'Analyzed script output for vulnerability indicators',
                        'Confirmed vulnerable service/version',
                        'Nmap does not perform exploitation - detection only'
                    ],
                    'exploit_attempt_details': {
                        'attempted': False,
                        'succeeded': False,
                        'note': 'Nmap is a scanning tool, not an exploitation tool'
                    }
                }
        else:
            # Generic fallback for other tools
            return {
                'method': tool_used or 'Unknown Verification Method',
                'process': ['Tool-specific verification procedure'],
                'exploit_attempt_details': {
                    'attempted': pentest_attempted,
                    'succeeded': verdict == 'EXPLOITED',
                    'failure_details': pentest_failures if pentest_attempted and verdict != 'EXPLOITED' else []
                }
            }

    def _get_errors(self, results: List[dict]) -> List[dict]:
        """Extract errors with detailed troubleshooting guidance"""
        errors = []
        for r in results:
            if r['verdict'] == 'ERROR':
                enhanced_result = r.copy()
                
                # Add error analysis and troubleshooting
                evidence_list = r.get('evidence', ['Unknown error'])
                error_msg = ' '.join(evidence_list).lower()
                
                # Determine error category and provide specific guidance
                if any(keyword in error_msg for keyword in ['network', 'connection', 'timeout']):
                    error_category = 'Network Connectivity'
                    troubleshooting_steps = [
                        'Verify target system is reachable from the scanning host',
                        'Check firewall rules between scanner and target',
                        'Confirm target IP/hostname is correct',
                        'Test basic connectivity: ping <target_ip>',
                        'Check if required ports are open: nmap -p <port> <target_ip>'
                    ]
                elif any(keyword in error_msg for keyword in ['permission', 'unauthorized', 'access']):
                    error_category = 'Permission/Authorization'
                    troubleshooting_steps = [
                        'Verify tool credentials are correct',
                        'Check if tool has sufficient privileges',
                        'For Metasploit: Ensure database access and proper workspace',
                        'For Nmap: May require root privileges for certain scans',
                        'Verify target service allows authentication'
                    ]
                elif 'timeout' in error_msg:
                    error_category = 'Timeout Issues'
                    troubleshooting_steps = [
                        'Increase tool timeout settings',
                        'Check if target is under heavy load',
                        'Verify network latency is acceptable',
                        'Consider running during off-peak hours'
                    ]
                else:
                    error_category = 'General Error'
                    troubleshooting_steps = [
                        'Verify tool installation and configuration',
                        'Check system resources (memory, disk space)',
                        'Review tool logs for detailed error information',
                        'Try running the tool manually outside the framework',
                        'Consider manual verification of this CVE'
                    ]
                
                enhanced_result['error_analysis'] = {
                    'category': error_category,
                    'error_details': evidence_list,
                    'troubleshooting_steps': troubleshooting_steps,
                    'recommended_actions': [
                        'Manual verification of this CVE',
                        'Retry later if issue appears temporary',
                        'Try alternative verification methods',
                        'Check tool-specific documentation',
                        'Report to system administrator if issue persists'
                    ]
                }
                
                errors.append(enhanced_result)
        
        return errors