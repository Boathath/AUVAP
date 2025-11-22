# Phase 6: Safety & Audit Logging

<objective>
Implement comprehensive safety controls and immutable audit logging to ensure responsible, traceable tool execution. This phase adds the safety governor, rate limiting, target authorization, and complete audit trails.

This is Phase 6 of 10.
</objective>

<context>
Before executing exploits, the system must verify authorization, check rate limits, and log all actions. This prevents accidental attacks on unauthorized systems and provides forensic audit trails.

Located at `/home/jay/Auvap/AUVAP_LLM/`.
</context>

<requirements>
## Directory Structure

```
src/
├── safety/
│   ├── __init__.py
│   ├── safety_governor.py
│   └── rate_limiter.py
└── utils/
    └── audit_logger.py  (add to existing logger.py)
```

## Safety Governor Implementation

File: `src/safety/safety_governor.py`

```python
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
        
        # Check 2: Target authorization
        if not self._is_authorized_target(cve.target):
            reason = f"Target {cve.target} not in authorized list"
            self.logger.error(f"❌ {reason}")
            return False, reason
        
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
    
    def _is_authorized_target(self, target: str) -> bool:
        """Check if target is in whitelist"""
        authorized = self.config.get('authorized_targets', [])
        return target in authorized
    
    def _requires_manual_approval(self, cve: CVECandidate) -> bool:
        """Check if severity requires manual approval"""
        requires_approval = self.config.get('require_approval_for', [])
        return cve.severity in requires_approval
    
    def _get_manual_approval(self, cve: CVECandidate) -> bool:
        """Prompt for manual approval"""
        print(f"\n⚠️  Manual approval required for {cve.severity} severity CVE")
        print(f"CVE: {cve.cve_id}")
        print(f"Target: {cve.get_target_string()}")
        print(f"Description: {cve.description[:100]}...")
        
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
```

## Rate Limiter

File: `src/safety/rate_limiter.py`

```python
from collections import defaultdict
from datetime import datetime, timedelta

class RateLimiter:
    """Track and enforce rate limits on exploitation attempts"""
    
    def __init__(self, max_exploits: int = 10, window_hours: int = 1):
        self.max_exploits = max_exploits
        self.window_hours = window_hours
        self.attempts = defaultdict(list)  # target -> [timestamp, ...]
        self.logger = logging.getLogger(__name__)
    
    def allow_exploit(self, target: str) -> bool:
        """
        Check if exploit is allowed for target
        
        Returns:
            True if within rate limit, False otherwise
        """
        now = datetime.now()
        window_start = now - timedelta(hours=self.window_hours)
        
        # Clean old attempts
        self.attempts[target] = [
            ts for ts in self.attempts[target]
            if ts > window_start
        ]
        
        # Check limit
        current_count = len(self.attempts[target])
        
        if current_count >= self.max_exploits:
            self.logger.warning(
                f"Rate limit exceeded for {target}: "
                f"{current_count}/{self.max_exploits} in last {self.window_hours}h"
            )
            return False
        
        # Record attempt
        self.attempts[target].append(now)
        self.logger.info(
            f"Rate limit check passed: {current_count + 1}/{self.max_exploits} "
            f"for {target}"
        )
        return True
    
    def get_stats(self, target: str) -> dict:
        """Get rate limit stats for target"""
        now = datetime.now()
        window_start = now - timedelta(hours=self.window_hours)
        
        recent_attempts = [
            ts for ts in self.attempts.get(target, [])
            if ts > window_start
        ]
        
        return {
            'target': target,
            'attempts': len(recent_attempts),
            'max_attempts': self.max_exploits,
            'window_hours': self.window_hours,
            'remaining': max(0, self.max_exploits - len(recent_attempts))
        }
```

## Audit Logger

Add to `src/utils/logger.py`:

```python
import json
from pathlib import Path

AUDIT_LOG_FILE = Path("logs/exploit_audit.log")

def log_audit_event(event_type: str, data: dict):
    """
    Log audit event in JSONL format (append-only)
    
    Args:
        event_type: Event type (execution, safety_bypass, manual_approval, etc.)
        data: Event data dictionary
    """
    # Ensure logs directory exists
    AUDIT_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    
    # Create audit entry
    entry = {
        "timestamp": datetime.now().isoformat(),
        "event_type": event_type,
        **data
    }
    
    # Append to audit log (JSONL format)
    with open(AUDIT_LOG_FILE, 'a') as f:
        f.write(json.dumps(entry) + '\n')
    
    # Also log to regular logger
    logger = logging.getLogger('audit')
    logger.info(f"[AUDIT] {event_type}: {data}")

def read_audit_log(filter_type: Optional[str] = None,
                  start_time: Optional[datetime] = None,
                  end_time: Optional[datetime] = None) -> List[dict]:
    """
    Read and filter audit log entries
    
    Args:
        filter_type: Filter by event type
        start_time: Filter entries after this time
        end_time: Filter entries before this time
    
    Returns:
        List of audit entries
    """
    if not AUDIT_LOG_FILE.exists():
        return []
    
    entries = []
    with open(AUDIT_LOG_FILE, 'r') as f:
        for line in f:
            try:
                entry = json.loads(line.strip())
                
                # Apply filters
                if filter_type and entry.get('event_type') != filter_type:
                    continue
                
                entry_time = datetime.fromisoformat(entry['timestamp'])
                if start_time and entry_time < start_time:
                    continue
                if end_time and entry_time > end_time:
                    continue
                
                entries.append(entry)
            except json.JSONDecodeError:
                continue
    
    return entries
```

## Integration

Update `src/tools/tool_executor.py` to use SafetyGovernor:

```python
class ToolExecutor:
    def __init__(self, config_manager: ConfigManager):
        # ... existing code ...
        self.safety_governor = SafetyGovernor(config_manager)
    
    def execute_tool(self, tool_name: str, params: dict, 
                     cve: CVECandidate, force: bool = False) -> ToolResult:
        """Execute tool with safety checks"""
        
        # Safety authorization
        authorized, reason = self.safety_governor.authorize_execution(
            cve, tool_name, force=force
        )
        
        if not authorized:
            log_audit_event("execution_blocked", {
                "cve_id": cve.cve_id,
                "target": cve.get_target_string(),
                "tool": tool_name,
                "reason": reason
            })
            
            return ToolResult(
                success=False,
                output="",
                error=f"Execution blocked: {reason}",
                execution_time=0,
                tool_name=tool_name
            )
        
        # Execute tool
        result = self.tools[tool_name].execute(params)
        
        # Log execution
        log_audit_event("tool_execution", {
            "cve_id": cve.cve_id,
            "target": cve.get_target_string(),
            "tool": tool_name,
            "success": result.success,
            "execution_time": result.execution_time,
            "authorized": True
        })
        
        return result
```

## Testing

File: `tests/test_safety.py`

```python
def test_safety_governor_authorized_target():
    """Test authorized target passes safety check"""

def test_safety_governor_unauthorized_target():
    """Test unauthorized target fails safety check"""

def test_rate_limiter_allows_within_limit():
    """Test rate limiter allows requests within limit"""

def test_rate_limiter_blocks_exceeded():
    """Test rate limiter blocks after limit exceeded"""

def test_audit_log_writes():
    """Test audit events are written to log"""

def test_audit_log_immutable():
    """Test audit log is append-only (no overwrites)"""

def test_force_flag_bypasses():
    """Test --force flag bypasses safety checks"""
```

</requirements>

<implementation>
1. Implement SafetyGovernor with all checks
2. Implement RateLimiter with time-windowed tracking
3. Add audit logging functions to logger.py
4. Integrate SafetyGovernor into ToolExecutor
5. Write comprehensive tests
6. Manually test with unauthorized target (should block)
</implementation>

<output>
- `./src/safety/safety_governor.py`
- `./src/safety/rate_limiter.py`
- Update `./src/utils/logger.py` (add audit functions)
- Update `./src/tools/tool_executor.py` (integrate safety)
- `./tests/test_safety.py`
</output>

<verification>
1. **Safety blocks unauthorized**: Test with target not in config
2. **Rate limit works**: Execute 11 exploits rapidly, 11th should fail
3. **Audit log created**: Check `logs/exploit_audit.log` exists
4. **Force flag works**: `--force` bypasses checks with warning
5. **Tests pass**: `pytest tests/test_safety.py -v`
</verification>

<success_criteria>
- [ ] SafetyGovernor with 5 safety checks
- [ ] RateLimiter tracks per-target attempts
- [ ] Audit logging in JSONL format
- [ ] Immutable audit log (append-only)
- [ ] Integration with ToolExecutor
- [ ] Manual approval for CRITICAL severity
- [ ] Business hours check (optional)
- [ ] Force flag bypass with logging
- [ ] At least 8 test cases
</success_criteria>

<notes>
**Critical Security**: The audit log must NEVER be deleted or modified. Treat it as immutable. Use logrotate for archival, not deletion.

**For AI Agent**: Safety is non-negotiable. Every tool execution must go through SafetyGovernor. Test thoroughly with unauthorized targets to ensure blocking works.
</notes>
