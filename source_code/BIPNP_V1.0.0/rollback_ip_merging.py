#!/usr/bin/env python3
"""
Rollback and comment out IP merging functionality
"""

def rollback_ip_merging():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # 1. Comment out IP merging in set_default_values method
    for i, line in enumerate(lines):
        if "# IP subnet merging to reduce output size" in line:
            # Comment out all IP merging lines
            j = i
            while j < len(lines) and not lines[j].strip().startswith("# ICMP"):
                if not lines[j].strip().startswith("#"):
                    lines[j] = "# " + lines[j]
                j += 1
            break
    
    # 2. Comment out IP merging in normalize_and_merge_ips method
    for i, line in enumerate(lines):
        if "# 5. Perform IP subnet merging" in line:
            # Comment out the IP merging lines and restore original return
            j = i
            while j < len(lines) and "return" not in lines[j]:
                if not lines[j].strip().startswith("#"):
                    lines[j] = "# " + lines[j]
                j += 1
            # Restore original return statement
            if j < len(lines) and "return" in lines[j]:
                lines[j] = "            # 5. Return standardized IP string"
                lines.insert(j + 1, "            return ','.join(unique_ips)")
            break
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    
    print("Successfully rolled back and commented out IP merging functionality")
    return True

if __name__ == "__main__":
    rollback_ip_merging()
