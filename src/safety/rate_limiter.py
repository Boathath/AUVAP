"""
Adaptive Rate Limiter with Smart Detection and Retry Logic.

This module provides intelligent rate limiting that:
- Detects ACTUAL rate limits from target responses (not hardcoded)
- Adapts per-system based on observed behavior
- Implements retry logic with exponential backoff
- Learns from connection patterns and errors
"""

import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple
from functools import wraps


class RateLimitStatus(Enum):
    """Status of rate limit detection."""
    OK = "ok"
    SOFT_LIMIT = "soft_limit"  # Slow responses detected
    HARD_LIMIT = "hard_limit"  # Explicit rate limit response
    BLOCKED = "blocked"  # Target is blocking us
    UNKNOWN = "unknown"


@dataclass
class TargetProfile:
    """Tracks rate limit behavior for a specific target."""
    target: str
    
    # Timing metrics
    request_times: List[datetime] = field(default_factory=list)
    response_times: List[float] = field(default_factory=list)  # Response time in seconds
    
    # Error tracking
    consecutive_errors: int = 0
    total_errors: int = 0
    last_error_time: Optional[datetime] = None
    error_types: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    
    # Adaptive limits (learned from target behavior)
    detected_limit: Optional[int] = None  # Requests per window
    detected_window: float = 60.0  # Window in seconds
    cooldown_until: Optional[datetime] = None
    
    # Baseline metrics (established during initial requests)
    baseline_response_time: Optional[float] = None
    baseline_established: bool = False
    
    # Success tracking
    successful_requests: int = 0
    
    def get_current_rate(self) -> float:
        """Calculate current requests per minute."""
        now = datetime.now()
        window_start = now - timedelta(seconds=60)
        recent = [t for t in self.request_times if t > window_start]
        return len(recent)
    
    def get_avg_response_time(self, window_seconds: int = 60) -> Optional[float]:
        """Get average response time over recent window."""
        if not self.response_times:
            return None
        # Use last N responses based on window
        recent_count = min(len(self.response_times), 10)
        recent = self.response_times[-recent_count:]
        return sum(recent) / len(recent)
    
    def is_in_cooldown(self) -> bool:
        """Check if target is in cooldown period."""
        if self.cooldown_until is None:
            return False
        return datetime.now() < self.cooldown_until
    
    def get_cooldown_remaining(self) -> float:
        """Get remaining cooldown time in seconds."""
        if not self.is_in_cooldown():
            return 0.0
        return (self.cooldown_until - datetime.now()).total_seconds()


class AdaptiveRateLimiter:
    """
    Intelligent rate limiter that detects and adapts to actual system limits.
    
    Key Features:
    - No hardcoded limits - learns from target responses
    - Detects rate limiting through response patterns
    - Automatic retry with exponential backoff
    - Per-target adaptive behavior
    """
    
    # Rate limit detection patterns in error messages
    RATE_LIMIT_PATTERNS = [
        "rate limit",
        "too many requests",
        "throttl",
        "slow down",
        "try again later",
        "429",
        "503",
        "temporarily unavailable",
        "connection refused",
        "connection reset",
        "timed out",
        "timeout",
    ]
    
    def __init__(
        self,
        initial_delay: float = 0.5,
        max_delay: float = 60.0,
        backoff_multiplier: float = 2.0,
        max_retries: int = 5,
        response_time_threshold: float = 3.0,  # Multiplier for detecting slowdown
        min_requests_for_baseline: int = 3,
    ):
        """
        Initialize the adaptive rate limiter.
        
        Args:
            initial_delay: Initial delay between requests (seconds)
            max_delay: Maximum delay during backoff (seconds)
            backoff_multiplier: Multiplier for exponential backoff
            max_retries: Maximum retry attempts
            response_time_threshold: Multiplier to detect slowdown vs baseline
            min_requests_for_baseline: Minimum requests to establish baseline
        """
        self.initial_delay = initial_delay
        self.max_delay = max_delay
        self.backoff_multiplier = backoff_multiplier
        self.max_retries = max_retries
        self.response_time_threshold = response_time_threshold
        self.min_requests_for_baseline = min_requests_for_baseline
        
        self.targets: Dict[str, TargetProfile] = {}
        self.logger = logging.getLogger(__name__)
        
        # Global state
        self._paused = False
        self._pause_until: Optional[datetime] = None
    
    def get_target_profile(self, target: str) -> TargetProfile:
        """Get or create a target profile."""
        if target not in self.targets:
            self.targets[target] = TargetProfile(target=target)
        return self.targets[target]
    
    def allow_request(self, target: str) -> Tuple[bool, str, float]:
        """
        Check if a request to target is allowed.
        
        Returns:
            Tuple of (allowed, reason, recommended_delay)
        """
        profile = self.get_target_profile(target)
        
        # Check global pause
        if self._paused and self._pause_until:
            if datetime.now() < self._pause_until:
                remaining = (self._pause_until - datetime.now()).total_seconds()
                return False, f"Global pause active ({remaining:.1f}s remaining)", remaining
            else:
                self._paused = False
                self._pause_until = None
        
        # Check target-specific cooldown
        if profile.is_in_cooldown():
            remaining = profile.get_cooldown_remaining()
            return False, f"Target in cooldown ({remaining:.1f}s remaining)", remaining
        
        # Check consecutive errors - adaptive backoff
        if profile.consecutive_errors >= 3:
            # Calculate adaptive delay based on error count
            delay = min(
                self.initial_delay * (self.backoff_multiplier ** profile.consecutive_errors),
                self.max_delay
            )
            if profile.last_error_time:
                elapsed = (datetime.now() - profile.last_error_time).total_seconds()
                if elapsed < delay:
                    wait_time = delay - elapsed
                    return False, f"Backing off after {profile.consecutive_errors} errors ({wait_time:.1f}s)", wait_time
        
        # Check for detected rate limit
        if profile.detected_limit:
            current_rate = profile.get_current_rate()
            if current_rate >= profile.detected_limit * 0.8:  # 80% of detected limit
                delay = profile.detected_window / profile.detected_limit
                return False, f"Approaching detected limit ({current_rate}/{profile.detected_limit})", delay
        
        # All checks passed
        recommended_delay = self._calculate_recommended_delay(profile)
        return True, "Request allowed", recommended_delay
    
    def _calculate_recommended_delay(self, profile: TargetProfile) -> float:
        """Calculate recommended delay between requests based on target behavior."""
        # If we have detected a limit, respect it
        if profile.detected_limit and profile.detected_window:
            return profile.detected_window / profile.detected_limit
        
        # If response times are increasing, slow down
        avg_time = profile.get_avg_response_time()
        if avg_time and profile.baseline_response_time:
            if avg_time > profile.baseline_response_time * self.response_time_threshold:
                # Response time degradation detected - slow down
                return min(avg_time * 2, self.max_delay)
        
        # Default: use initial delay
        return self.initial_delay
    
    def record_request(self, target: str) -> None:
        """Record that a request was made to target."""
        profile = self.get_target_profile(target)
        profile.request_times.append(datetime.now())
        
        # Clean old request times (keep last hour)
        cutoff = datetime.now() - timedelta(hours=1)
        profile.request_times = [t for t in profile.request_times if t > cutoff]
    
    def record_response(
        self,
        target: str,
        success: bool,
        response_time: float,
        error_message: Optional[str] = None,
        status_code: Optional[int] = None
    ) -> RateLimitStatus:
        """
        Record response from target and detect rate limiting.
        
        Args:
            target: Target identifier
            success: Whether request succeeded
            response_time: Response time in seconds
            error_message: Error message if failed
            status_code: HTTP status code if applicable
            
        Returns:
            Detected rate limit status
        """
        profile = self.get_target_profile(target)
        profile.response_times.append(response_time)
        
        # Keep response times bounded
        if len(profile.response_times) > 100:
            profile.response_times = profile.response_times[-100:]
        
        if success:
            profile.consecutive_errors = 0
            profile.successful_requests += 1
            
            # Establish baseline from first successful requests
            if not profile.baseline_established:
                if profile.successful_requests >= self.min_requests_for_baseline:
                    profile.baseline_response_time = profile.get_avg_response_time()
                    profile.baseline_established = True
                    self.logger.debug(
                        f"Baseline established for {target}: "
                        f"{profile.baseline_response_time:.2f}s avg response time"
                    )
            
            # Check for soft rate limiting (slowdown)
            if profile.baseline_response_time:
                if response_time > profile.baseline_response_time * self.response_time_threshold:
                    self.logger.info(
                        f"Soft rate limit detected for {target}: "
                        f"response time {response_time:.2f}s vs baseline {profile.baseline_response_time:.2f}s"
                    )
                    return RateLimitStatus.SOFT_LIMIT
            
            return RateLimitStatus.OK
        
        # Handle errors
        profile.consecutive_errors += 1
        profile.total_errors += 1
        profile.last_error_time = datetime.now()
        
        # Detect rate limiting from error
        status = self._detect_rate_limit_from_error(
            profile, error_message, status_code
        )
        
        return status
    
    def _detect_rate_limit_from_error(
        self,
        profile: TargetProfile,
        error_message: Optional[str],
        status_code: Optional[int]
    ) -> RateLimitStatus:
        """Detect if error indicates rate limiting."""
        error_lower = (error_message or "").lower()
        
        # Check for explicit rate limit status codes
        if status_code in [429, 503]:
            self._apply_rate_limit_detection(profile, "explicit_status_code")
            return RateLimitStatus.HARD_LIMIT
        
        # Check for rate limit patterns in error message
        for pattern in self.RATE_LIMIT_PATTERNS:
            if pattern in error_lower:
                profile.error_types[pattern] += 1
                
                if pattern in ["connection refused", "connection reset"]:
                    self._apply_rate_limit_detection(profile, "connection_blocked")
                    return RateLimitStatus.BLOCKED
                elif pattern in ["timed out", "timeout"]:
                    self._apply_rate_limit_detection(profile, "timeout")
                    return RateLimitStatus.SOFT_LIMIT
                else:
                    self._apply_rate_limit_detection(profile, "rate_limit_message")
                    return RateLimitStatus.HARD_LIMIT
        
        return RateLimitStatus.UNKNOWN
    
    def _apply_rate_limit_detection(self, profile: TargetProfile, reason: str) -> None:
        """Apply rate limit detection - set cooldown and learn limits."""
        current_rate = profile.get_current_rate()
        
        # Set detected limit slightly below current rate
        if current_rate > 0:
            profile.detected_limit = max(1, int(current_rate * 0.7))
            self.logger.info(
                f"Rate limit detected for {profile.target} ({reason}): "
                f"setting limit to {profile.detected_limit}/min"
            )
        
        # Apply cooldown based on consecutive errors
        cooldown_seconds = min(
            self.initial_delay * (self.backoff_multiplier ** profile.consecutive_errors),
            self.max_delay
        )
        profile.cooldown_until = datetime.now() + timedelta(seconds=cooldown_seconds)
        
        self.logger.warning(
            f"Cooldown applied to {profile.target}: {cooldown_seconds:.1f}s"
        )
    
    def execute_with_retry(
        self,
        target: str,
        operation: Callable[[], Any],
        operation_name: str = "operation"
    ) -> Tuple[bool, Any, str]:
        """
        Execute an operation with automatic retry on rate limits.
        
        Args:
            target: Target identifier
            operation: Callable to execute
            operation_name: Name for logging
            
        Returns:
            Tuple of (success, result, message)
        """
        last_error = None
        
        for attempt in range(self.max_retries + 1):
            # Check if we're allowed to make the request
            allowed, reason, delay = self.allow_request(target)
            
            if not allowed:
                if attempt < self.max_retries:
                    self.logger.info(
                        f"Rate limit: {reason}. Waiting {delay:.1f}s before retry "
                        f"(attempt {attempt + 1}/{self.max_retries + 1})"
                    )
                    time.sleep(delay)
                    continue
                else:
                    return False, None, f"Max retries exceeded. Last: {reason}"
            
            # Record the request
            self.record_request(target)
            start_time = time.time()
            
            try:
                result = operation()
                response_time = time.time() - start_time
                
                # Record successful response
                status = self.record_response(
                    target, 
                    success=True, 
                    response_time=response_time
                )
                
                if status == RateLimitStatus.SOFT_LIMIT:
                    self.logger.info(
                        f"Soft rate limit detected, slowing down for {target}"
                    )
                
                return True, result, f"Success after {attempt + 1} attempt(s)"
                
            except Exception as e:
                response_time = time.time() - start_time
                error_msg = str(e)
                last_error = error_msg
                
                # Record failed response
                status = self.record_response(
                    target,
                    success=False,
                    response_time=response_time,
                    error_message=error_msg
                )
                
                # Determine if we should retry
                if status in [RateLimitStatus.HARD_LIMIT, RateLimitStatus.BLOCKED]:
                    profile = self.get_target_profile(target)
                    wait_time = profile.get_cooldown_remaining()
                    
                    if attempt < self.max_retries:
                        self.logger.warning(
                            f"Rate limit hit for {target}: {error_msg}. "
                            f"Waiting {wait_time:.1f}s before retry "
                            f"(attempt {attempt + 1}/{self.max_retries + 1})"
                        )
                        time.sleep(wait_time)
                        continue
                
                elif status == RateLimitStatus.SOFT_LIMIT:
                    # For soft limits, add a small delay but continue
                    if attempt < self.max_retries:
                        delay = self._calculate_recommended_delay(
                            self.get_target_profile(target)
                        )
                        self.logger.info(
                            f"Soft limit for {target}, waiting {delay:.1f}s"
                        )
                        time.sleep(delay)
                        continue
                
                else:
                    # Unknown error - might not be rate limit related
                    if attempt < self.max_retries:
                        delay = self.initial_delay * (self.backoff_multiplier ** attempt)
                        self.logger.warning(
                            f"Error on {target}: {error_msg}. "
                            f"Retrying in {delay:.1f}s"
                        )
                        time.sleep(delay)
                        continue
        
        return False, None, f"Failed after {self.max_retries + 1} attempts. Last error: {last_error}"
    
    def get_stats(self, target: str) -> Dict[str, Any]:
        """Get comprehensive stats for a target."""
        profile = self.get_target_profile(target)
        
        return {
            "target": target,
            "current_rate_per_minute": profile.get_current_rate(),
            "detected_limit": profile.detected_limit,
            "detected_window_seconds": profile.detected_window,
            "baseline_response_time": profile.baseline_response_time,
            "avg_response_time": profile.get_avg_response_time(),
            "consecutive_errors": profile.consecutive_errors,
            "total_errors": profile.total_errors,
            "successful_requests": profile.successful_requests,
            "in_cooldown": profile.is_in_cooldown(),
            "cooldown_remaining": profile.get_cooldown_remaining(),
            "error_types": dict(profile.error_types),
        }
    
    def reset_target(self, target: str) -> None:
        """Reset rate limit tracking for a target."""
        if target in self.targets:
            del self.targets[target]
            self.logger.info(f"Rate limit tracking reset for {target}")
    
    def pause_all(self, seconds: float) -> None:
        """Pause all requests for specified duration."""
        self._paused = True
        self._pause_until = datetime.now() + timedelta(seconds=seconds)
        self.logger.warning(f"All requests paused for {seconds}s")
    
    def resume_all(self) -> None:
        """Resume all requests."""
        self._paused = False
        self._pause_until = None
        self.logger.info("All requests resumed")


# Legacy compatibility - wrap old interface
class RateLimiter:
    """
    Legacy rate limiter interface for backward compatibility.
    Now wraps AdaptiveRateLimiter internally.
    """
    
    def __init__(self, max_exploits: int = 100, window_hours: int = 1):
        """
        Initialize rate limiter.
        
        NOTE: max_exploits and window_hours are now suggestions, not hard limits.
        The adaptive system will learn actual limits from target responses.
        """
        self._adaptive = AdaptiveRateLimiter(
            initial_delay=0.5,
            max_delay=60.0,
            max_retries=5,
        )
        self.max_exploits = max_exploits  # Kept for reference only
        self.window_hours = window_hours
        self.logger = logging.getLogger(__name__)
        
        self.logger.info(
            f"RateLimiter initialized with adaptive detection "
            f"(suggested limit: {max_exploits}/hour, actual limits learned from targets)"
        )
    
    def allow_exploit(self, target: str) -> bool:
        """
        Check if exploit is allowed for target.
        
        Returns:
            True if allowed, False if rate limited
        """
        allowed, reason, delay = self._adaptive.allow_request(target)
        
        if not allowed:
            self.logger.warning(f"Rate limit for {target}: {reason}")
        else:
            self._adaptive.record_request(target)
            
        return allowed
    
    def record_result(
        self,
        target: str,
        success: bool,
        response_time: float = 1.0,
        error_message: Optional[str] = None
    ) -> RateLimitStatus:
        """
        Record exploitation result for adaptive learning.
        
        Args:
            target: Target IP/host
            success: Whether exploitation succeeded
            response_time: Time taken for the operation
            error_message: Error message if failed
            
        Returns:
            Detected rate limit status
        """
        return self._adaptive.record_response(
            target=target,
            success=success,
            response_time=response_time,
            error_message=error_message
        )
    
    def execute_with_retry(
        self,
        target: str,
        operation: Callable[[], Any],
        operation_name: str = "exploit"
    ) -> Tuple[bool, Any, str]:
        """
        Execute operation with automatic retry on rate limits.
        
        Args:
            target: Target identifier
            operation: Callable to execute
            operation_name: Name for logging
            
        Returns:
            Tuple of (success, result, message)
        """
        return self._adaptive.execute_with_retry(target, operation, operation_name)
    
    def get_stats(self, target: str) -> Dict[str, Any]:
        """Get rate limit stats for target."""
        stats = self._adaptive.get_stats(target)
        
        # Add legacy fields for compatibility
        stats["attempts"] = stats.get("successful_requests", 0) + stats.get("total_errors", 0)
        stats["max_attempts"] = self.max_exploits
        stats["window_hours"] = self.window_hours
        stats["remaining"] = "adaptive"  # No fixed remaining
        
        return stats
    
    def get_wait_time(self, target: str) -> float:
        """Get recommended wait time before next request."""
        allowed, reason, delay = self._adaptive.allow_request(target)
        return delay if not allowed else 0.0
    
    def reset(self, target: str) -> None:
        """Reset rate limiting for a target."""
        self._adaptive.reset_target(target)
