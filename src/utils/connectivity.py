"""
Connectivity utilities for target reachability verification.

Provides functions to check if targets are reachable before attempting
any penetration testing operations.
"""

import socket
import subprocess
import logging
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed


@dataclass
class ConnectivityResult:
    """Result of a connectivity check."""
    target: str
    reachable: bool
    method: str  # "tcp", "icmp", or "combined"
    latency_ms: Optional[float] = None
    error: Optional[str] = None
    port_checked: Optional[int] = None


def check_tcp_port(
    target: str,
    port: int,
    timeout: float = 5.0
) -> Tuple[bool, Optional[float], Optional[str]]:
    """
    Check if a TCP port is reachable on a target.
    
    Args:
        target: Target IP or hostname
        port: TCP port to check
        timeout: Connection timeout in seconds
        
    Returns:
        Tuple of (reachable, latency_ms, error_message)
    """
    import time
    
    try:
        start_time = time.time()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        latency = (time.time() - start_time) * 1000  # Convert to ms
        sock.close()
        
        if result == 0:
            return True, latency, None
        else:
            return False, None, f"Port {port} closed or filtered (error code: {result})"
    except socket.timeout:
        return False, None, f"Connection timed out after {timeout}s"
    except socket.gaierror as e:
        return False, None, f"DNS resolution failed: {e}"
    except socket.error as e:
        return False, None, f"Socket error: {e}"
    except Exception as e:
        return False, None, f"Unexpected error: {e}"


def check_icmp_ping(
    target: str,
    timeout: float = 5.0,
    count: int = 1
) -> Tuple[bool, Optional[float], Optional[str]]:
    """
    Check if a target responds to ICMP ping.
    
    Note: ICMP may be blocked by firewalls, so this is not always reliable.
    
    Args:
        target: Target IP or hostname
        timeout: Ping timeout in seconds
        count: Number of ping packets to send
        
    Returns:
        Tuple of (reachable, latency_ms, error_message)
    """
    import platform
    
    try:
        # Determine ping command based on platform
        system = platform.system().lower()
        if system == "windows":
            cmd = ["ping", "-n", str(count), "-w", str(int(timeout * 1000)), target]
        else:
            cmd = ["ping", "-c", str(count), "-W", str(int(timeout)), target]
        
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout + 2  # Add buffer for subprocess overhead
        )
        
        if result.returncode == 0:
            # Try to parse latency from output
            output = result.stdout
            latency = None
            
            # Parse average latency (works for most ping outputs)
            if "time=" in output:
                try:
                    # Extract time=X.XXms pattern
                    import re
                    match = re.search(r"time[=<](\d+\.?\d*)\s*ms", output)
                    if match:
                        latency = float(match.group(1))
                except (ValueError, AttributeError):
                    pass
            
            return True, latency, None
        else:
            return False, None, f"Host unreachable (ping returned {result.returncode})"
            
    except subprocess.TimeoutExpired:
        return False, None, f"Ping timed out after {timeout}s"
    except FileNotFoundError:
        return False, None, "Ping command not available on this system"
    except Exception as e:
        return False, None, f"Ping error: {e}"


def check_host_reachable(
    target: str,
    port: Optional[int] = None,
    timeout: float = 5.0,
    use_icmp: bool = True,
    use_tcp: bool = True
) -> ConnectivityResult:
    """
    Check if a target host is reachable using multiple methods.
    
    First tries TCP connection if port is specified, then falls back to ICMP.
    
    Args:
        target: Target IP or hostname
        port: Optional TCP port to check (if specified, TCP is tried first)
        timeout: Connection timeout in seconds
        use_icmp: Whether to try ICMP ping
        use_tcp: Whether to try TCP connection
        
    Returns:
        ConnectivityResult with reachability status
    """
    logger = logging.getLogger(__name__)
    
    # If port is specified and TCP is enabled, try TCP first
    if port and use_tcp:
        reachable, latency, error = check_tcp_port(target, port, timeout)
        if reachable:
            logger.debug(f"Target {target}:{port} is reachable via TCP (latency: {latency:.1f}ms)")
            return ConnectivityResult(
                target=target,
                reachable=True,
                method="tcp",
                latency_ms=latency,
                port_checked=port
            )
        else:
            logger.debug(f"TCP check failed for {target}:{port}: {error}")
    
    # Try common ports if no specific port was given
    if use_tcp and not port:
        common_ports = [80, 443, 22, 445, 139, 3389]
        for test_port in common_ports:
            reachable, latency, error = check_tcp_port(target, test_port, timeout=2.0)
            if reachable:
                logger.debug(f"Target {target} reachable on port {test_port}")
                return ConnectivityResult(
                    target=target,
                    reachable=True,
                    method="tcp",
                    latency_ms=latency,
                    port_checked=test_port
                )
    
    # Try ICMP ping as fallback
    if use_icmp:
        reachable, latency, error = check_icmp_ping(target, timeout)
        if reachable:
            logger.debug(f"Target {target} is reachable via ICMP (latency: {latency}ms)")
            return ConnectivityResult(
                target=target,
                reachable=True,
                method="icmp",
                latency_ms=latency
            )
        else:
            logger.debug(f"ICMP check failed for {target}: {error}")
    
    # All methods failed
    error_msg = f"Target {target} is unreachable"
    if port:
        error_msg += f" (port {port} not responding)"
    
    return ConnectivityResult(
        target=target,
        reachable=False,
        method="combined",
        error=error_msg,
        port_checked=port
    )


def check_targets_batch(
    targets: List[Tuple[str, Optional[int]]],
    timeout: float = 5.0,
    max_workers: int = 10
) -> Dict[str, ConnectivityResult]:
    """
    Check connectivity for multiple targets in parallel.
    
    Args:
        targets: List of (target, port) tuples. Port can be None.
        timeout: Connection timeout per target in seconds
        max_workers: Maximum concurrent checks
        
    Returns:
        Dictionary mapping target to ConnectivityResult
    """
    logger = logging.getLogger(__name__)
    results: Dict[str, ConnectivityResult] = {}
    
    # Deduplicate targets
    unique_targets = list(set(targets))
    
    if not unique_targets:
        return results
    
    logger.info(f"Checking connectivity for {len(unique_targets)} unique target(s)...")
    
    with ThreadPoolExecutor(max_workers=min(max_workers, len(unique_targets))) as executor:
        future_to_target = {
            executor.submit(
                check_host_reachable,
                target,
                port,
                timeout
            ): (target, port)
            for target, port in unique_targets
        }
        
        for future in as_completed(future_to_target):
            target, port = future_to_target[future]
            try:
                result = future.result()
                results[target] = result
                
                if result.reachable:
                    logger.debug(f"  [OK] {target} - reachable via {result.method}")
                else:
                    logger.warning(f"  [FAIL] {target} - {result.error}")
                    
            except Exception as e:
                logger.error(f"  [ERROR] {target} - check failed: {e}")
                results[target] = ConnectivityResult(
                    target=target,
                    reachable=False,
                    method="error",
                    error=str(e),
                    port_checked=port
                )
    
    # Summary
    reachable_count = sum(1 for r in results.values() if r.reachable)
    logger.info(
        f"Connectivity check complete: {reachable_count}/{len(results)} targets reachable"
    )
    
    return results


def validate_target_format(target: str) -> Tuple[bool, Optional[str]]:
    """
    Validate that a target string is a valid IP address or hostname.
    
    Args:
        target: Target string to validate
        
    Returns:
        Tuple of (is_valid, error_message)
    """
    import re
    
    if not target or not target.strip():
        return False, "Target cannot be empty"
    
    target = target.strip()
    
    # Check for valid IPv4
    ipv4_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    if re.match(ipv4_pattern, target):
        # Validate each octet
        octets = target.split(".")
        for octet in octets:
            if int(octet) > 255:
                return False, f"Invalid IPv4 address: octet {octet} > 255"
        return True, None
    
    # Check for valid IPv6 (simplified check)
    if ":" in target:
        try:
            socket.inet_pton(socket.AF_INET6, target)
            return True, None
        except socket.error:
            return False, f"Invalid IPv6 address: {target}"
    
    # Check for valid hostname
    hostname_pattern = r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$"
    if re.match(hostname_pattern, target):
        return True, None
    
    return False, f"Invalid target format: {target}"
