#!/usr/bin/env python3
"""
Test IP merging functionality
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from policy_processor_gui import PolicyProcessor

def test_ip_merge():
    """Test IP merging functionality"""
    processor = PolicyProcessor()
    
    # Test cases
    test_cases = [
        "10.252.71.138,10.252.71.139",
        "10.252.71.1,10.252.71.2,10.252.71.3,10.252.71.4",
        "10.252.71.128/27",
        "10.252.71.1,10.252.71.2,10.252.71.3,10.252.71.4,10.252.71.5,10.252.71.6,10.252.71.7,10.252.71.8",
        "10.252.71.1\n10.252.71.2\n10.252.71.3\n10.252.71.4"
    ]
    
    print("Testing IP merging functionality:")
    print("=" * 50)
    
    for i, test_ip in enumerate(test_cases, 1):
        print(f"\nTest {i}: {test_ip}")
        result = processor.normalize_and_merge_ips(test_ip)
        print(f"Result: {result}")
        print("-" * 30)

if __name__ == "__main__":
    test_ip_merge()
