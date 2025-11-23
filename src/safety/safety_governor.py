import logging
from typing import Tuple
from datetime import datetime
from src.config.config_manager import ConfigManager
from src.models.cve_candidate import CVECandidate
from src.safety.rate_limiter import RateLimiter
from src.utils.logger import log_audit_event

class SafetyGovernor:
    """Enforce safety rules before exploitation"""
    
    def __init__(self, config_manager: ConfigManager):
        self.config = config_manager.get_safety_config()
        self.rate_limiter = RateLimiter(
            max_exploits=self.config.get('max_exploits_per_hour', 10)
        )
        self.logger = logging.getLogger(__name__)
    
    def authorize_execution(self, cve: CVECandidate, 
                           tool_name: str, force: bool = False) -> Tuple[bool, str]:
        """
        Check if CVE exploitation is authorized
        
        NEW APPROACH: Authorize each target individually when needed
        
        Returns:
            (authorized: bool, reason: str)
        """
        # Check 1: Force flag bypasses checks (with warning)
        if force:
            self.logger.warning(f"⚠️  Safety checks bypassed with --force for {cve.cve_id}")
            log_audit_event("safety_bypass", {
                "cve_id": cve.cve_id,
                "target": cve.get_target_string(),
                "tool": tool_name,
                "reason": "force flag"
            })
            return True, "Force flag enabled"
        
        # NEW: Check 2: Runtime target authorization
        if not self._authorize_target_runtime(cve):
            return False, "Target authorization denied"
        
        # Check 3: Rate limiting
        if not self.rate_limiter.allow_exploit(cve.target):
            reason = f"Rate limit exceeded for {cve.target}"
            self.logger.error(f"❌ {reason}")
            return False, reason
        
        # Check 4: Severity approval requirement
        if self._requires_manual_approval(cve):
            if not self._get_manual_approval(cve):
                return False, "Manual approval denied"
        
        # Check 5: Business hours (if configured)
        if self.config.get('business_hours_only', False):
            if not self._is_business_hours():
                return False, "Outside business hours"
        
        # All checks passed
        self.logger.info(f"✅ Authorized exploitation of {cve.cve_id}")
        return True, "All safety checks passed"
    
    def _authorize_target_runtime(self, cve: CVECandidate) -> bool:
        """
        NEW: Authorize target at runtime with user confirmation
        """
        target = cve.target
        
        # Check if we've already authorized this target in this session
        if not hasattr(self, '_session_authorized_targets'):
            self._session_authorized_targets = set()
        
        if target in self._session_authorized_targets:
            self.logger.debug(f"Target {target} already authorized in this session")
            return True
        
        # Show target information and ask for authorization
        print(f"\n🔐 Target Authorization Required")
        print(f"=" * 50)
        print(f"Target IP: {target}")
        print(f"Port: {cve.port}")
        print(f"Service: {cve.service or 'Unknown'}")
        print(f"Version: {cve.version or 'Unknown'}")
        print(f"CVE: {cve.cve_id}")
        print(f"Severity: {cve.severity}")
        print(f"CVSS Score: {cve.cvss_score or 'N/A'}")
        
        if cve.description:
            print(f"Description: {cve.description[:150]}...")
        
        print("=" * 50)
        
        # Get user confirmation
        try:
            response = input(f"Authorize testing on {target}? [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nAuthorization cancelled by user")
            return False
        
        if response in ['y', 'yes']:
            self._session_authorized_targets.add(target)
            log_audit_event("target_authorized", {
                "target": target,
                "cve_id": cve.cve_id,
                "user_confirmation": True
            })
            self.logger.info(f"✅ Target {target} authorized for testing")
            return True
        else:
            log_audit_event("target_authorization_denied", {
                "target": target,
                "cve_id": cve.cve_id,
                "user_confirmation": False
            })
            self.logger.warning(f"❌ Target {target} authorization denied")
            return False
    
    def _requires_manual_approval(self, cve: CVECandidate) -> bool:
        """Check if severity requires manual approval"""
        requires_approval = self.config.get('require_approval_for', [])
        return cve.severity in requires_approval
    
    def _get_manual_approval(self, cve: CVECandidate) -> bool:
        """Prompt for manual approval"""
        print(f"\n⚠️  Manual approval required for {cve.severity} severity CVE")
        print(f"CVE: {cve.cve_id}")
        print(f"Target: {cve.get_target_string()}")
        description = cve.description or "No description available"
        print(f"Description: {description[:100]}...")
        
        response = input("Approve exploitation? [y/N]: ")
        approved = response.lower() == 'y'
        
        log_audit_event("manual_approval", {
            "cve_id": cve.cve_id,
            "approved": approved
        })
        
        return approved
    
    def _is_business_hours(self) -> bool:
        """Check if current time is within business hours (9am-5pm weekdays)"""
        now = datetime.now()
        return (now.weekday() < 5 and  # Monday-Friday
                9 <= now.hour < 17)      # 9am-5pm
