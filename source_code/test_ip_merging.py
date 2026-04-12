#!/usr/bin/env python3
"""
Test IP merging logic directly
"""

import ipaddress

def test_merge_ips_to_subnets(ip_str: str) -> str:
    """Test version of merge_ips_to_subnets"""
    if not ip_str or ip_str.strip() == '' or ip_str.strip() == 'any':
        return ip_str
    
    print(f"DEBUG: merge_ips_to_subnets called with: {ip_str}")
    
    try:
        # Parse IP addresses
        ips = []
        for ip in ip_str.split(','):
            ip = ip.strip()
            if ip and ip != 'any':
                try:
                    ips.append(ipaddress.IPv4Address(ip))
                except ValueError:
                    # If not a single IP, check if it's already a subnet format
                    try:
                        network = ipaddress.IPv4Network(ip, strict=False)
                        if network.prefixlen < 32:
                            ips.append(network)  # Already a subnet, keep as is
                    except:
                        continue
        
        print(f"DEBUG: Parsed IPs: {ips}")
        
        if not ips:
            return ip_str
        
        # Separate single IPs and networks
        single_ips = []
        networks = []
        
        for ip in ips:
            if isinstance(ip, ipaddress.IPv4Address):
                single_ips.append(ip)
            else:
                networks.append(ip)
        
        print(f"DEBUG: Single IPs to merge: {single_ips}")
        print(f"DEBUG: Existing networks: {networks}")
        
        # Sort and merge single IPs
        if single_ips:
            single_ips.sort()
            print(f"DEBUG: Sorted single IPs: {single_ips}")
            
            # Use ipaddress.summarize_address_range to generate optimal subnets
            summarized_networks = []
            i = 0
            while i < len(single_ips):
                j = i
                # Find continuous IP range
                while j + 1 < len(single_ips) and int(single_ips[j + 1]) == int(single_ips[j]) + 1:
                    print(f"DEBUG: {single_ips[j]} and {single_ips[j + 1]} are consecutive")
                    j += 1
                
                # Generate subnet
                if i != j:  # Has continuous range
                    print(f"DEBUG: Summarizing range from {single_ips[i]} to {single_ips[j]}")
                    summarized = ipaddress.summarize_address_range(single_ips[i], single_ips[j])
                    summarized_networks.extend(summarized)
                    print(f"DEBUG: Summarized to: {list(summarized)}")
                else:  # Single IP
                    print(f"DEBUG: Keeping single IP: {single_ips[i]}")
                    summarized_networks.append(single_ips[i])
                
                i = j + 1
            
            # Merge all networks
            all_networks = networks + summarized_networks
        else:
            all_networks = networks
        
        print(f"DEBUG: All networks before conversion: {all_networks}")
        
        # Convert to string format
        result = []
        for item in all_networks:
            if isinstance(item, ipaddress.IPv4Network):
                if item.prefixlen == 32:
                    result.append(str(item.network_address))
                else:
                    result.append(str(item))
            else:
                result.append(str(item))
        
        merged_result = ','.join(result)
        
        print(f"DEBUG: Final merged result: {merged_result}")
        
        if merged_result != ip_str:
            print(f"SUCCESS: IP subnet merging: {ip_str} -> {merged_result}")
        
        return merged_result
        
    except Exception as e:
        print(f"ERROR: IP subnet merging failed: {e}")
        return ip_str

if __name__ == "__main__":
    # Test the specific case from the logs
    test_ip = "10.252.71.138,10.252.71.139"
    result = test_merge_ips_to_subnets(test_ip)
    print(f"Input: {test_ip}")
    print(f"Output: {result}")
    print()
    
    # Test another case
    test_ip2 = "10.252.71.138,10.252.71.139,10.252.71.140"
    result2 = test_merge_ips_to_subnets(test_ip2)
    print(f"Input: {test_ip2}")
    print(f"Output: {result2}")
