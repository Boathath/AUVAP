from collections import defaultdict
from datetime import datetime, timedelta
import logging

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
