#!/usr/bin/env python3
"""
Add debug logging to IP merging to understand why it's not working
"""

def add_debug_logging():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # Add debug logging to merge_ips_to_subnets method
    for i, line in enumerate(lines):
        if "def merge_ips_to_subnets(self, ip_str: str) -> str:" in line:
            # Add debug logging after the method definition
            lines.insert(i + 1, "        self.log_message(f\"DEBUG: merge_ips_to_subnets called with: {ip_str}\")")
            break
    
    # Add debug logging for IP parsing
    for i, line in enumerate(lines):
        if "ips = []" in line and "ip_str.split" in lines[i+1] if i+1 < len(lines) else False:
            lines.insert(i + 3, "            self.log_message(f\"DEBUG: Parsed IPs: {ips}\")")
            break
    
    # Add debug logging for single IPs
    for i, line in enumerate(lines):
        if "single_ips.sort()" in line:
            lines.insert(i + 1, "            self.log_message(f\"DEBUG: Single IPs to merge: {single_ips}\")")
            break
    
    # Add debug logging for result
    for i, line in enumerate(lines):
        if "merged_result = ','.join(result)" in line:
            lines.insert(i + 1, "            self.log_message(f\"DEBUG: Final merged result: {merged_result}\")")
            break
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    
    print("Successfully added debug logging to IP merging")
    return True

if __name__ == "__main__":
    add_debug_logging()
