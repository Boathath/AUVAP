import logging
from typing import Tuple, List, Dict, Set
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
        
        # Track bulk approvals and target authorizations for this session
        self._bulk_approved_cves: Set[str] = set()
        self._session_authorized_targets: Set[str] = set()
    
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
            if cve.cve_id not in self._bulk_approved_cves:
                return False, "Manual approval required - use bulk approval first"
        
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
    
    def get_bulk_approval(self, cves: List[CVECandidate]) -> Tuple[bool, List[str]]:
        """
        Get bulk approval for all critical/high severity CVEs and targets
        
        Returns:
            (approved: bool, approved_cve_ids: List[str])
        """
        # Group CVEs by target and severity
        targets_to_authorize: Dict[str, List[CVECandidate]] = {}
        critical_high_cves = []
        
        for cve in cves:
            # Check if target authorization is needed
            if cve.target not in self._session_authorized_targets:
                if cve.target not in targets_to_authorize:
                    targets_to_authorize[cve.target] = []
                targets_to_authorize[cve.target].append(cve)
            
            # Check if CVE requires manual approval
            if self._requires_manual_approval(cve) and cve.cve_id not in self._bulk_approved_cves:
                critical_high_cves.append(cve)
        
        # If nothing needs approval, return True
        if not targets_to_authorize and not critical_high_cves:
            return True, list(self._bulk_approved_cves)
        
        print(f"\n🔐 BULK AUTHORIZATION REQUIRED")
        print("=" * 60)
        
        # Show targets needing authorization
        if targets_to_authorize:
            print(f"\n📍 TARGETS TO AUTHORIZE:")
            for target, target_cves in targets_to_authorize.items():
                print(f"\n   Target: {target}")
                for cve in target_cves[:3]:  # Show max 3 CVEs per target
                    print(f"      • {cve.cve_id} ({cve.severity}) - {cve.service or 'Unknown'}")
                if len(target_cves) > 3:
                    print(f"      ... and {len(target_cves) - 3} more CVEs")
        
        # Show critical/high CVEs needing approval
        if critical_high_cves:
            print(f"\n⚠️  CRITICAL/HIGH SEVERITY CVES REQUIRING APPROVAL:")
            for cve in critical_high_cves:
                print(f"\n   • {cve.cve_id} ({cve.severity})")
                print(f"     Target: {cve.get_target_string()}")
                print(f"     CVSS: {cve.cvss_score or 'N/A'}")
                if cve.description:
                    print(f"     Description: {cve.description[:100]}...")
        
        print("=" * 60)
        
        # Get user confirmation
        try:
            response = input(f"\nAuthorize ALL targets and CVEs above? [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nAuthorization cancelled by user")
            return False, []
        
        if response in ['y', 'yes']:
            # Authorize all targets
            for target in targets_to_authorize.keys():
                self._session_authorized_targets.add(target)
                log_audit_event("target_authorized", {
                    "target": target,
                    "bulk_approval": True,
                    "user_confirmation": True
                })
            
            # Approve all critical/high CVEs
            approved_cve_ids = []
            for cve in critical_high_cves:
                self._bulk_approved_cves.add(cve.cve_id)
                approved_cve_ids.append(cve.cve_id)
                log_audit_event("manual_approval", {
                    "cve_id": cve.cve_id,
                    "approved": True,
                    "bulk_approval": True
                })
            
            targets_count = len(targets_to_authorize)
            cves_count = len(critical_high_cves)
            
            self.logger.info(f"✅ Bulk authorization approved: {targets_count} targets, {cves_count} CVEs")
            print(f"\n✅ Bulk authorization approved!")
            print(f"   Targets authorized: {targets_count}")
            print(f"   Critical/High CVEs approved: {cves_count}")
            
            return True, approved_cve_ids
        else:
            log_audit_event("bulk_authorization_denied", {
                "targets_offered": len(targets_to_authorize),
                "cves_offered": len(critical_high_cves),
                "user_confirmation": False
            })
            
            self.logger.warning("❌ Bulk authorization denied")
            print("\n❌ Bulk authorization denied")
            return False, []
    
    def clear_session_authorizations(self):
        """Clear all session authorizations (for testing)"""
        self._bulk_approved_cves.clear()
        self._session_authorized_targets.clear()
        self.logger.info("Session authorizations cleared")
