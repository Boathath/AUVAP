import logging
from typing import Any, Callable, Tuple, List, Dict, Optional, Set
from datetime import datetime
from src.config.config_manager import ConfigManager
from src.models.cve_candidate import CVECandidate
from src.safety.rate_limiter import RateLimiter, AdaptiveRateLimiter, RateLimitStatus
from src.utils.logger import log_audit_event


class SafetyGovernor:
    """Enforce safety rules before exploitation with adaptive rate limiting."""
    
    def __init__(self, config_manager: ConfigManager):
        self.config = config_manager.get_safety_config()
        
        # Get rate limit config with smart defaults
        rate_config = self.config.get("rate_limiting", {})
        
        # Initialize adaptive rate limiter with configurable parameters
        self.rate_limiter = RateLimiter(
            max_exploits=rate_config.get("suggested_max_per_hour", 100),
            window_hours=rate_config.get("window_hours", 1)
        )
        
        # Direct access to adaptive limiter for advanced operations
        self._adaptive_limiter = self.rate_limiter._adaptive
        
        # Configure adaptive behavior from config
        if rate_config.get("initial_delay"):
            self._adaptive_limiter.initial_delay = rate_config["initial_delay"]
        if rate_config.get("max_delay"):
            self._adaptive_limiter.max_delay = rate_config["max_delay"]
        if rate_config.get("max_retries"):
            self._adaptive_limiter.max_retries = rate_config["max_retries"]
        if rate_config.get("backoff_multiplier"):
            self._adaptive_limiter.backoff_multiplier = rate_config["backoff_multiplier"]
        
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
        
        # Check 3: Rate limiting (now adaptive - learns from actual target responses)
        if not self.rate_limiter.allow_exploit(cve.target):
            stats = self.rate_limiter.get_stats(cve.target)
            wait_time = self.rate_limiter.get_wait_time(cve.target)
            
            if wait_time > 0:
                reason = (
                    f"Rate limit detected for {cve.target}. "
                    f"Wait {wait_time:.1f}s or use execute_with_retry() for automatic handling."
                )
            else:
                reason = (
                    f"Rate limit for {cve.target}. "
                    f"Stats: {stats.get('consecutive_errors', 0)} consecutive errors, "
                    f"detected limit: {stats.get('detected_limit', 'learning')}/min"
                )
            self.logger.warning(f"Rate limit: {reason}")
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
    
    def execute_with_retry(
        self,
        cve: CVECandidate,
        operation: Callable[[], Any],
        tool_name: str = "exploit",
        force: bool = False
    ) -> Tuple[bool, Any, str]:
        """
        Execute an exploitation operation with automatic retry on rate limits.
        
        This method handles:
        - Safety authorization checks
        - Automatic retry with exponential backoff
        - Rate limit detection and adaptation
        - Comprehensive error handling
        
        Args:
            cve: The CVE candidate being exploited
            operation: Callable that performs the actual exploitation
            tool_name: Name of the tool for logging
            force: Whether to bypass safety checks
            
        Returns:
            Tuple of (success, result, message)
        """
        # First, check authorization
        authorized, auth_reason = self.authorize_execution(cve, tool_name, force)
        if not authorized:
            return False, None, f"Authorization denied: {auth_reason}"
        
        # Execute with retry using adaptive rate limiter
        success, result, message = self.rate_limiter.execute_with_retry(
            target=cve.target,
            operation=operation,
            operation_name=f"{tool_name}:{cve.cve_id}"
        )
        
        # Log the result
        if success:
            log_audit_event("exploit_success", {
                "cve_id": cve.cve_id,
                "target": cve.target,
                "tool": tool_name,
                "message": message
            })
        else:
            log_audit_event("exploit_failed", {
                "cve_id": cve.cve_id,
                "target": cve.target,
                "tool": tool_name,
                "message": message
            })
        
        return success, result, message
    
    def record_exploit_result(
        self,
        target: str,
        success: bool,
        response_time: float = 1.0,
        error_message: Optional[str] = None
    ) -> RateLimitStatus:
        """
        Record exploitation result for adaptive rate limiting.
        
        Call this after each exploit attempt to help the rate limiter
        learn the target's actual limits.
        
        Args:
            target: Target IP/host
            success: Whether the exploit succeeded
            response_time: Time taken for the operation
            error_message: Error message if failed
            
        Returns:
            Detected rate limit status
        """
        status = self.rate_limiter.record_result(
            target=target,
            success=success,
            response_time=response_time,
            error_message=error_message
        )
        
        if status == RateLimitStatus.HARD_LIMIT:
            self.logger.warning(
                f"Hard rate limit detected for {target}. "
                f"Automatic backoff applied."
            )
        elif status == RateLimitStatus.BLOCKED:
            self.logger.error(
                f"Target {target} appears to be blocking connections. "
                f"Extended cooldown applied."
            )
        elif status == RateLimitStatus.SOFT_LIMIT:
            self.logger.info(
                f"Soft rate limit detected for {target}. "
                f"Slowing down requests."
            )
        
        return status
    
    def get_rate_limit_stats(self, target: str) -> Dict[str, Any]:
        """
        Get comprehensive rate limiting stats for a target.
        
        Args:
            target: Target IP/host
            
        Returns:
            Dictionary with rate limit statistics including:
            - current_rate_per_minute: Current request rate
            - detected_limit: Learned rate limit (if any)
            - consecutive_errors: Number of consecutive errors
            - in_cooldown: Whether target is in cooldown
            - cooldown_remaining: Seconds until cooldown ends
        """
        return self.rate_limiter.get_stats(target)
    
    def reset_rate_limit(self, target: str) -> None:
        """
        Reset rate limiting for a target.
        
        Use this to clear learned rate limits and start fresh.
        
        Args:
            target: Target IP/host to reset
        """
        self.rate_limiter.reset(target)
        self.logger.info(f"Rate limit tracking reset for {target}")
