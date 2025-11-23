#!/usr/bin/env python3
"""
Quick test script for the new progress tracking system
"""
import time
from src.utils.display import ProgressTracker

def test_progress_tracker():
    """Test the ProgressTracker class"""
    
    print("Testing ProgressTracker\n")
    print("=" * 60)
    
    # Create tracker with callback
    def print_callback(description: str, progress: float):
        bar_width = 40
        filled = int(bar_width * progress / 100)
        bar = "█" * filled + "░" * (bar_width - filled)
        print(f"\r[{bar}] {progress:5.1f}% - {description}", end="", flush=True)
    
    tracker = ProgressTracker(total_cves=3, update_callback=print_callback)
    
    # Simulate CVE 1
    print("\n\nCVE 1:")
    tracker.start_cve(0, "CVE-2021-44228")
    time.sleep(0.5)
    
    tracker.update_step('executing', 'CVE-2021-44228', 'nmap_scan')
    time.sleep(1.0)
    
    tracker.update_step('evaluating', 'CVE-2021-44228', '')
    time.sleep(0.5)
    
    tracker.update_step('storing', 'CVE-2021-44228', '')
    time.sleep(0.2)
    
    tracker.complete_cve('CVE-2021-44228', 'CONFIRMED')
    print()
    
    # Simulate CVE 2
    print("\n\nCVE 2:")
    tracker.start_cve(1, "CVE-2014-6271")
    time.sleep(0.5)
    
    tracker.update_step('executing', 'CVE-2014-6271', 'metasploit_exploit')
    time.sleep(1.0)
    
    tracker.update_step('evaluating', 'CVE-2014-6271', '')
    time.sleep(0.5)
    
    tracker.update_step('storing', 'CVE-2014-6271', '')
    time.sleep(0.2)
    
    tracker.complete_cve('CVE-2014-6271', 'EXPLOITED')
    print()
    
    # Simulate CVE 3
    print("\n\nCVE 3:")
    tracker.start_cve(2, "CVE-2017-5638")
    time.sleep(0.5)
    
    tracker.update_step('executing', 'CVE-2017-5638', 'nmap_scan')
    time.sleep(1.0)
    
    tracker.update_step('evaluating', 'CVE-2017-5638', '')
    time.sleep(0.5)
    
    tracker.update_step('storing', 'CVE-2017-5638', '')
    time.sleep(0.2)
    
    tracker.complete_cve('CVE-2017-5638', 'FALSE_POSITIVE')
    print()
    
    print("\n\n" + "=" * 60)
    print("Test completed!")
    print(f"Final progress: {tracker.get_progress():.1f}%")

if __name__ == "__main__":
    test_progress_tracker()
