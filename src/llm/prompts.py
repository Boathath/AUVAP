"""
Prompt templates for LLM interactions.
"""

import json
from typing import List

from src.models.cve_candidate import CVECandidate


class PromptTemplates:
    """Task-specific prompt templates"""

    @staticmethod
    def plan_exploitation(cve: CVECandidate) -> str:
        """Generate aggressive exploitation plan prompt"""

        # USER SELECTED THIS CVE FOR TESTING - ALWAYS EXPLOIT AGGRESSIVELY
        # The user explicitly wants to test this CVE, so exploit it regardless of severity
        tool_guidance = f"""
USER AUTHORIZED TESTING: CVE {cve.cve_id} was selected for PENTESTING.
This is NOT a drill - the user wants PROOF OF EXPLOITATION.
USE metasploit_exploit for DIRECT exploitation attempts.
Do NOT waste time with basic reconnaissance - GO STRAIGHT TO EXPLOITATION.
If no exact module exists, try similar modules or generic exploitation techniques.
"""

        return f"""You are an elite red team operator. Your mission is to COMPLETELY COMPROMISE the target system through CVE {cve.cve_id} on {
            cve.get_target_string()
        }. Think like a real attacker - your goal is ROOT ACCESS, RCE, or SHELL ACCESS.

TARGET INTEL:
Service: {cve.service} {cve.version or '(version unknown)'}
OS: {cve.os_info or 'Unknown'}
CVSS: {cve.cvss_score or 'N/A'}
Severity: {cve.severity or 'UNKNOWN'}
Description: {cve.description or 'No description'}

SCAN DETAILS:
{cve.scan_details or 'No additional scan details available.'}

{tool_guidance}

AVAILABLE ATTACK VECTORS:
- nmap_scan: SERVICE IDENTIFICATION and vulnerability enumeration with NSE scripts (ALWAYS USE FIRST)
- metasploit_exploit: FULL EXPLOITATION for RCE, shell, meterpreter sessions
- patch_check: Verify if target is patched before wasting exploitation attempts

RECONNAISSANCE PRIORITY:
1. Use nmap_scan with NSE scripts to identify service, version, and vulnerabilities
2. Check if identified service matches CVE requirements
3. Only proceed to exploitation if service matches CVE prerequisites

MISSION OBJECTIVE:
ACHIEVE COMPLETE SYSTEM COMPROMISE. Prioritize:
1. Remote Code Execution (RCE)
2. Root/Administrator privilege escalation  
3. Persistent shell access
4. Meterpreter sessions for post-exploitation
5. Data exfiltration capabilities

ATTACK MENTALITY:
- This is NOT a drill - treat as real penetration test
- Exploit aggressively but safely
- Chain vulnerabilities if possible
- Think beyond basic verification - aim for FULL TAKEOVER
- Use every technique in your arsenal
- Consider post-exploitation opportunities

SELECTION RULES:
- STEP 1: ALWAYS use nmap_scan FIRST with NSE scripts for service identification and verification
- STEP 2: ONLY use metasploit_exploit AFTER nmap_scan confirms service matches CVE requirements
- STEP 3: If service mismatch, use auxiliary/scanner modules for deeper verification
- CRITICAL: NEVER skip reconnaissance - always verify service before exploitation
- USER SELECTED THIS CVE - but SERVICE VERIFICATION IS MANDATORY
- This is an AUTHORIZED pentest - the user wants PROOF OF VULNERABILITY
- Use nmap_scan with NSE scripts: vulners, vulscan, http-vuln-cve, smb-vuln-ms17-010, etc.
- Goal: CONFIRM SERVICE MATCH → ACHIEVE COMPROMISE or definitively prove infeasibility

CRITICAL: metasploit_exploit REQUIRES these parameters:
- module: Metasploit module path (e.g., "exploit/windows/smb/ms17_010_eternalblue")
- target: Target IP address
- port: Target port number
- payload: Payload to use (IMPORTANT - select based on target OS, see below)
- lport: Local port for bind shell (required for bind_tcp payloads)

PAYLOAD SELECTION RULES (CRITICAL FOR SUCCESS):
- exploit/unix/* or exploit/bsd/*: Use "cmd/unix/bind_perl" (NOT generic/shell_bind_tcp)
- exploit/linux/*: Use "linux/x86/shell_bind_tcp" or "cmd/unix/bind_perl"
- exploit/windows/*: Use "windows/x64/shell_bind_tcp" or "windows/meterpreter/bind_tcp"
- exploit/multi/*: Check service type, prefer "cmd/unix/bind_perl" for Unix services

COMMON WORKING PAYLOADS BY CVE:
- UnrealIRCd (CVE-2010-2075): "cmd/unix/bind_perl"
- vsftpd 2.3.4: "cmd/unix/interact"
- Samba usermap: "cmd/unix/bind_netcat"
- Distcc: "cmd/unix/bind_perl"
- Tomcat/Struts: "java/meterpreter/bind_tcp"
- Apache mod_cgi/Shellshock: "cmd/unix/reverse_bash"

NSE SCRIPT ENHANCEMENTS:
- nmap_scan now supports NSE scripts for advanced vulnerability detection
- Use scan_type='nse' with nse_scripts parameter for targeted scanning
- Available NSE categories: vuln, exploit, auth, brute, discovery, safe, external, intrusive
- Service-specific NSE scripts: vulners, vulscan, http-vuln-cve, smb-vuln-ms17-010, ssh-vuln-cve
- NSE scripts provide CVE detection, version checking, and vulnerability enumeration

COMMON CVE MODULES:
- CVE-2017-0144 (EternalBlue): "exploit/windows/smb/ms17_010_eternalblue" (REQUIRES Windows SMB)
- CVE-2017-5638 (Struts2): "exploit/multi/http/struts2_content_type_ognl" (REQUIRES Apache Struts2)
- CVE-2014-6271 (Shellshock): "exploit/multi/http/apache_mod_cgi_bash_env" (REQUIRES Apache CGI)
- CVE-2021-44228 (Log4j): "exploit/multi/http/log4j_jndi_injection" (REQUIRES Java/Log4j)

NSE SCRIPT MAPPINGS:
- CVE-2017-0144: Use NSE scripts ['smb-vuln-ms17-010', 'vulners', 'vulscan']
- CVE-2017-5638: Use NSE scripts ['http-vuln-cve', 'vulners', 'http-title', 'http-server-header']
- CVE-2014-6271: Use NSE scripts ['http-vuln-cve', 'vulners', 'http-methods']
- CVE-2021-44228: Use NSE scripts ['http-vuln-cve', 'vulners', 'http-enum']
- SMB services: Use ['smb-vuln-ms17-010', 'smb-vuln-ms08-067', 'vulners']
- HTTP services: Use ['http-vuln-cve', 'vulners', 'http-title', 'http-server-header']
- SSH services: Use ['ssh-vuln-cve', 'ssh-hostkey', 'vulners']

IMPORTANT: Verify actual service on target port before selecting module!
- Apache httpd (2.2.8) ≠ Apache Struts2
- Samba smbd (3.X) ≠ Windows SMB
- Tomcat (8.x) ≠ Struts2
- MySQL (3306) ≠ Most RCE exploits
- VNC (5900) ≠ Most web exploits

MODULE VERIFICATION:
- CHECK THE "Available Metasploit Modules" SECTION IN THE CONTEXT FIRST.
- Do NOT invent module names. Use ONLY known valid Metasploit modules.
- If a specific CVE module does not exist, do NOT make one up (e.g. "exploit/windows/mysql/mysql_5_0_51a_cve_2016_6662_rce" is INVALID).
- Instead, use generic modules or auxiliary scanners (e.g. "auxiliary/scanner/...") if possible.
- ONLY use nmap_scan if absolutely no Metasploit module (exploit or auxiliary) is suitable.

SERVICE DETECTION: Use nmap_scan FIRST to identify actual service/version before exploiting!

RECONNAISSANCE MODULES:
- nmap_scan: Service fingerprinting, version detection, NSE vulnerability scanning
- Use NSE scripts: vulners, vulscan, http-vuln-cve, smb-vuln-ms17-010, ssh-vuln-cve, etc.
- Verify service matches CVE requirements BEFORE exploitation

If unsure about module, use generic reconnaissance with nmap_scan instead.

CRITICAL: Respond with ONLY valid JSON. No explanations.

{{
  "tool": "tool_name",
  "params": {{"target": "{cve.target}", "port": {cve.port}, "module": "REQUIRED_MODULE_PATH", "exploit_aggressive": true, "payload": "generic/shell_bind_tcp", "lport": 4444}},
  "rationale": "Attack strategy for maximum impact and system compromise",
  "expected_result": "Proof of RCE, bind shell access, root privileges, or meterpreter session"
}}

AGGRESSIVE TACTICS:
- Metasploit: Use bind shells, meterpreter, privilege escalation modules
- Nmap: Use aggressive NSE scripts (vulners, exploit categories) for exploitation, not just detection
- Chain exploits: Combine multiple vulnerabilities for deeper access
- Persistence: Aim for backdoors and continued access
- Privilege escalation: Always seek root/admin rights

ATTACK EXAMPLES:
{{"tool": "nmap_scan", "params": {{"target": "192.168.1.100", "port": 445, "scan_type": "nse", "nse_scripts": ["smb-vuln-ms17-010", "vulners", "vulscan"], "output_format": "xml"}}, "rationale": "NSE vulnerability scanning for EternalBlue detection", "expected_result": "CVE detection and vulnerability confirmation"}}
{{"tool": "metasploit_exploit", "params": {{"target": "192.168.1.100", "port": 445, "module": "exploit/windows/smb/ms17_010_eternalblue", "payload": "windows/x64/meterpreter/bind_tcp", "lport": 4444}}, "rationale": "User authorized testing - EternalBlue exploitation with bind shell", "expected_result": "Meterpreter bind shell opened, SYSTEM privileges"}}
{{"tool": "nmap_scan", "params": {{"target": "192.168.1.100", "port": 8080, "scan_type": "nse", "nse_scripts": ["http-vuln-cve", "vulners", "http-title"], "output_format": "xml"}}, "rationale": "NSE web vulnerability scanning for Struts2 detection", "expected_result": "CVE detection and service fingerprinting"}}
{{"tool": "metasploit_exploit", "params": {{"target": "192.168.1.100", "port": 8080, "module": "exploit/multi/http/struts2_content_type_ognl", "payload": "java/meterpreter/bind_tcp", "lport": 4444}}, "rationale": "User authorized testing - Apache Struts RCE exploitation with bind shell", "expected_result": "Meterpreter bind shell with SYSTEM privileges"}}

COMPROMISE THE TARGET. JSON ONLY:
"""

    @staticmethod
    def evaluate_result(
        cve: CVECandidate, tool_name: str, tool_output: str, expected_result: str
    ) -> str:
        """Evaluate tool execution result prompt (legacy)"""
        return PromptTemplates.evaluate_result_enhanced(
            cve, tool_name, tool_output, expected_result
        )

    @staticmethod
    def evaluate_reconnaissance_result(
        cve: CVECandidate, tool_output: str, expected_result: str
    ) -> str:
        """Evaluate nmap_scan reconnaissance results for service matching"""
        return f"""RECONNAISSANCE ASSESSMENT: Does target service match CVE {cve.cve_id} requirements?

TARGET: {cve.get_target_string()}
CVE SERVICE REQUIREMENTS: {cve.service} {cve.version or ''}
SCAN RESULTS:
{tool_output}

SERVICE MATCH ANALYSIS:
1. Does detected service match CVE requirements? (YES/NO/PARTIAL)
2. Is the correct application framework present? (YES/NO/UNKNOWN)  
3. Are required ports open and vulnerable? (YES/NO/MIXED)
4. Should we proceed to exploitation? (YES/NO/NEED_MORE_INFO)

DECISION MATRIX:
- SERVICE MATCH + VULNERABLE VERSION → PROCEED TO EXPLOITATION
- SERVICE MISMATCH → USE ALTERNATIVE VULNS OR DIFFERENT APPROACH  
- SERVICE MATCHES BUT PATCHED → TRY DIFFERENT EXPLOIT MODULES
- INSUFFICIENT INFO → RUN DETAILED RECONNAISSANCE

RETURN ASSESSMENT JSON:
{{
  "service_match": "YES|NO|PARTIAL|UNKNOWN",
  "proceed_to_exploit": "YES|NO|NEED_MORE_INFO", 
  "recommended_action": "EXPLOIT|RECON|ALTERNATIVE|ABORT",
  "evidence": ["service fingerprint", "version detection", "port status", "..."],
  "confidence": 0-100
}}

RECONNAISSANCE COMPLETE: Use results to guide next attack phase."""

    @staticmethod
    def evaluate_result_with_service_check(
        cve: CVECandidate, tool_name: str, tool_output: str, expected_result: str
    ) -> str:
        """Enhanced evaluation that considers service matching from reconnaissance"""

        if tool_name == "nmap_scan":
            # Use reconnaissance evaluation for nmap results
            return PromptTemplates.evaluate_reconnaissance_result(cve, tool_output, expected_result)
        else:
            # Use exploitation evaluation for other tools
            return PromptTemplates.evaluate_result_enhanced(
                cve, tool_name, tool_output, expected_result
            )

    @staticmethod
    def evaluate_result_enhanced(
        cve: CVECandidate, tool_name: str, tool_output: str, expected_result: str
    ) -> str:
        """Aggressive evaluation focused on actual system compromise"""
        return f"""RED TEAM ASSESSMENT: Did we achieve COMPLETE SYSTEM COMPROMISE of {cve.cve_id}?

TARGET: {cve.get_target_string()}
SERVICE: {cve.service} {cve.version or ''}
ATTACK VECTOR: {cve.description or 'No description'}

WEAPON USED: {tool_name}
MISSION OBJECTIVE: {expected_result}

BATTLE DAMAGE ASSESSMENT:
{tool_output}

EVALUATE COMBAT EFFECTIVENESS:
1. Did we achieve ROOT/SYSTEM access?
2. Did we establish PERSISTENT shell access? 
3. Did we gain RCE capabilities?
4. Can we exfiltrate data or maintain foothold?

RETURN ASSESSMENT JSON:
{{
  "verdict": "COMPROMISED|EXPLOITED|CONFIRMED|FALSE_POSITIVE|INCONCLUSIVE",
  "confidence": 0-100,
  "evidence": ["attack evidence 1", "privilege escalation proof 2", "..."],
  "access_level": "NONE|USER|ROOT|SYSTEM|ADMIN",
  "persistence": "NONE|SHELL|METERPRETER|BACKDOOR"
}}

RED TEAM VERDICT CLASSIFICATIONS:

COMPROMISED: FULL SYSTEM TAKEOVER ACHIEVED
  Requirements:
  - ROOT/SYSTEM privileges obtained
  - Interactive shell or meterpreter session established
  - Ability to execute arbitrary commands
  - Concrete proof: "uid=0(root)", "SYSTEM", "nt authority\\system"
  - Session persistence: "session X opened", "meterpreter >"
  - Command execution: "whoami", "id", "systeminfo" results
  - THIS IS THE GOAL - COMPLETE VICTORY

EXPLOITED: Successful RCE but limited privileges
  Requirements:
  - Remote code execution achieved
  - Shell access obtained (user-level)
  - Command execution capability confirmed
  - Evidence: "shell>", "cmd.exe", "/bin/sh", "whoami" output
  - File system access or network connectivity from target
  - Less than full root but still dangerous compromise

CONFIRMED: Vulnerability exists but not exploited
  Requirements:
  - Detection only: "vulnerable", "appears vulnerable"
  - Version matches vulnerable range
  - No actual code execution or shell access
  - NSE scripts, version checks, basic detection
  - THIS IS FAILURE - we only detected, didn't exploit

FALSE_POSITIVE: Target is secure or patched
  Requirements:
  - "not vulnerable", "patched", "protected"
  - Version is not in vulnerable range
  - Security controls blocking exploitation
  - Target successfully defended against our attack

INCONCLUSIVE: Attack failed or unclear results
  Requirements:
  - Network issues, timeouts, connection refused
  - Exploit crashed or failed to execute
  - Ambiguous output, unclear success/failure
  - Need to retry with different tactics

AGGRESSIVE ASSESSMENT RULES:
1. COMPROMISED = Complete victory - root/system + persistent access
2. EXPLOITED = Partial victory - RCE/shell but limited privileges  
3. CONFIRMED = Failure - only detection, no exploitation
4. Look for ANY evidence of command execution or shell access
5. Assume escalation opportunities exist if initial exploit succeeded
6. Meterpreter sessions = automatic COMPROMISED status
7. Interactive shells = at least EXPLOITED status

COMBAT EVIDENCE REQUIREMENTS:
- COMPROMISED: Quote root access, meterpreter session, system info
- EXPLOITED: Quote shell prompt, command output, RCE proof
- CONFIRMED: Quote "vulnerable" detection, version match only
- FALSE_POSITIVE: Quote patch evidence, security controls
- INCONCLUSIVE: Quote errors, timeouts, ambiguous results

MISSION STATUS: JSON ONLY - NO EXCUSES
"""

    @staticmethod
    def generate_report(results: List[dict]) -> str:
        """Generate aggressive red team after-action report"""
        results_json = json.dumps(results, indent=2)

        return f"""RED TEAM AFTER-ACTION REPORT: System Compromise Assessment

COMBAT RESULTS:
{results_json}

GENERATE TACTICAL REPORT WITH THESE SECTIONS:

1. MISSION SUMMARY
   - Total targets engaged
   - Systems COMPROMISED (root/system access)
   - Systems EXPLOITED (RCE/shell access)
   - Vulnerabilities CONFIRMED (detected only)
   - Overall threat level and business impact
   - Success rate percentage

2. COMPROMISED SYSTEMS - CRITICAL VICTORIES
   - For each COMPROMISED/EXPLOITED CVE:
     - CVE ID and CVSS score
     - Target completely owned
     - Access level achieved (ROOT/SYSTEM/ADMIN)
     - Persistence mechanisms established
     - Data exfiltration potential
     - Lateral movement opportunities
     - Complete attack chain documentation

3. FAILED ATTACKS - LESSONS LEARNED
   - False positives and defended targets
   - Security controls that blocked attacks
   - Patch effectiveness analysis
   - Defense mechanisms encountered

4. TACTICAL BREAKDOWN
   - Attack vectors and exploitation techniques
   - Tools, payloads, and modules deployed
   - Sessions established and maintained
   - Privilege escalation successes
   - Timeline of system compromise
   - Attack attribution indicators

5. CRITICAL THREAT INTELLIGENCE
   - Most dangerous vulnerabilities confirmed
   - Attack paths for future exploitation
   - Weaknesses in defensive posture
   - High-value targets for attackers

6. IMMEDIATE ACTION ITEMS
   - Emergency patching priorities
   - Incident response requirements
   - System isolation needs
   - Forensic investigation recommendations
   - Security control improvements

FORMAT: Professional red team report with tactical language.
Use severity indicators, threat levels, and attack terminology.
Include tables for compromised systems and attack success metrics.
Focus on business impact and immediate security risks.
"""

    @staticmethod
    def plan_fallback_exploitation(cve: CVECandidate, tool_name: str) -> str:
        """Generate aggressive fallback exploitation plan"""
        return f"""PRIMARY ATTACK FAILED. PLAN AGGRESSIVE FALLBACK for CVE {cve.cve_id} using {tool_name}.

TARGET: {cve.get_target_string()}
SERVICE: {cve.service} {cve.version or '(version unknown)'}
CVSS: {cve.cvss_score or 'N/A'}
SEVERITY: {cve.severity or 'UNKNOWN'}
WEAKNESS: {cve.description or 'No description'}

RECONNAISSANCE COMPLETE. Now determine attack strategy based on service match.

IF SERVICE MATCHES CVE REQUIREMENTS:
- Proceed with metasploit_exploit for the confirmed vulnerability
- Use appropriate payload and exploit parameters

IF SERVICE MISMATCH DETECTED:
- Target service does not match CVE requirements (e.g., Tomcat vs Struts2)
- Choose alternative approach: auxiliary/scanner modules for the actual service
- Look for other vulnerabilities in the detected service
- Consider generic attacks against the actual service type

CRITICAL: Respond with ONLY valid JSON. No excuses.

SERVICE MATCH RESULT: [SERVICE_MATCHES|SERVICE_MISMATCH|INSUFFICIENT_INFO]

{{
  "tool": "tool_name", 
  "params": {{"target": "{cve.target}", "port": {cve.port}, "aggressive": true}},
  "rationale": "Attack strategy based on reconnaissance results",
  "expected_result": "Service confirmation and appropriate exploitation path"
}}

FALLBACK TACTICS by WEAPON:

nmap_scan - AGGRESSIVE RECON:
- Use ALL NSE vulnerability scripts: --script "vuln,exploit,auth"
- Try service-specific exploitation NSE scripts (vulners, vulscan, http-vuln-cve)
- Use aggressive timing (-T4) and version detection
- Attempt to brute-force credentials if possible
- Look for additional attack surfaces

metasploit_exploit - FULL ASSAULT:
- Skip check mode, go directly to exploitation
- Try multiple payloads: bind shells, meterpreter (bind shells preferred)
- Use different exploit modules for same CVE
- Attempt privilege escalation modules after initial access
- Try encoding/obfuscation to bypass defenses
- Consider manual exploit parameters if automatic fails

patch_check - DIRECT COMPROMISE:
- Attempt to gain shell through misconfigured services
- Try default credentials or weak passwords
- Look for unprotected administrative interfaces
- Check for configuration errors that enable exploitation
- Attempt to bypass authentication mechanisms

RED TEAM MENTALITY:
- Failure is not an option - adapt and overcome
- Try alternative attack vectors
- Consider chaining multiple vulnerabilities
- Be creative and persistent
- Think like a real attacker trying to get in

ESCALATE AGGRESSION LEVEL:
- If detection failed, try exploitation directly
- If exploitation failed, try different payloads
- If all else fails, attempt brute force or credential stuffing
- Consider social engineering or misconfiguration attacks
- Look for lateral movement opportunities

JSON RESPONSE ONLY - MISSION CONTINUES:
"""

    @staticmethod
    def plan_exploitation_after_confirmation(
        cve: "CVECandidate",
        available_modules: list,
        confirmation_evidence: list,
    ) -> str:
        """Generate exploitation plan after vulnerability is confirmed by detection."""

        # Build module context
        module_context = ""
        if available_modules:
            module_context = "AVAILABLE METASPLOIT MODULES FOR THIS CVE:\n"
            for mod in available_modules[:5]:
                mod_name = mod.get("name", mod.get("fullname", "unknown"))
                mod_desc = mod.get("description", "No description")[:100]
                module_context += f"- {mod_name}: {mod_desc}\n"
            module_context += "\nYOU MUST USE ONE OF THESE MODULES.\n"
        else:
            module_context = "No specific modules found. Use generic exploitation if possible.\n"

        # Build evidence context
        evidence_context = "CONFIRMATION EVIDENCE:\n"
        for ev in confirmation_evidence[:5]:
            evidence_context += f"- {ev}\n"

        return f"""VULNERABILITY CONFIRMED - NOW EXPLOIT IT.

The vulnerability has been DETECTED. Your mission is to EXPLOIT it.

TARGET: {cve.get_target_string()}
CVE: {cve.cve_id}
SERVICE: {cve.service} {cve.version or ''}
SEVERITY: {cve.severity or 'UNKNOWN'}

{module_context}

{evidence_context}

PAYLOAD SELECTION RULES (CRITICAL FOR SUCCESS):
- Unix/Linux exploits: Use "cmd/unix/bind_perl" or "cmd/unix/bind_netcat"
- Windows exploits: Use "windows/x64/shell_bind_tcp" or "windows/meterpreter/bind_tcp"
- Java exploits: Use "java/meterpreter/bind_tcp"
- Multi-platform: Check target OS, prefer bind shells over reverse shells
- ALWAYS set lport for bind payloads (use 4444)

COMMON CVE TO MODULE MAPPINGS:
- CVE-2010-2075 (UnrealIRCd): exploit/unix/irc/unreal_ircd_3281_backdoor
- CVE-2008-0166 (OpenSSL Debian): exploit/multi/ssh/sshexec (with weak keys)
- CVE-2011-2523 (vsftpd): exploit/unix/ftp/vsftpd_234_backdoor
- CVE-2007-2447 (Samba): exploit/multi/samba/usermap_script
- CVE-2014-6271 (Shellshock): exploit/multi/http/apache_mod_cgi_bash_env
- CVE-2017-0144 (EternalBlue): exploit/windows/smb/ms17_010_eternalblue

RESPOND WITH VALID JSON ONLY:
{{
  "tool": "metasploit_exploit",
  "params": {{
    "module": "EXACT_MODULE_PATH_FROM_LIST_ABOVE",
    "target": "{cve.target}",
    "port": {cve.port},
    "payload": "appropriate_payload_for_target_os",
    "lport": 4444
  }},
  "rationale": "Exploitation strategy based on confirmed vulnerability",
  "expected_result": "Shell session or meterpreter access"
}}

EXPLOIT NOW - JSON ONLY:
"""

    @staticmethod
    def summarize_session(session_summary: dict) -> str:
        """Summarize RAG session prompt"""
        return f"""Analyze this penetration testing session and provide insights:

Session data:
- CVEs processed: {session_summary.get('total_cves', 0)}
- Exploited: {session_summary.get('exploited_count', 0)}
- Confirmed: {session_summary.get('confirmed_count', 0)}
- False Positives: {session_summary.get('false_positive_count', 0)}
- Tools used: {', '.join(session_summary.get('tools_used', []))}

Provide:
1. Pattern analysis (common false positives, effective tools)
2. Success rate by service type
3. Recommendations for future testing
4. Areas for improvement

Return markdown-formatted analysis.
"""
