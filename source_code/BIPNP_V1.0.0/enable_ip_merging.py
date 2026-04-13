#!/usr/bin/env python3
"""
Enable IP subnet merging in set_default_values method
"""

def enable_ip_merging():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    # Find the location in set_default_values method where we should add IP merging
    # We'll add it after the protocol processing but before port processing
    
    # Look for the line: "ICMP protocol doesn't need port settings"
    lines = content.split('\n')
    
    insert_index = -1
    for i, line in enumerate(lines):
        if 'ICMP' in line and 'protocol' in line and 'port' in line:
            # Found the ICMP section, insert before this
            insert_index = i
            break
    
    if insert_index == -1:
        print("Could not find the right location to insert IP merging")
        return False
    
    # Prepare the IP merging code to insert
    ip_merging_code = [
        "            # IP subnet merging to reduce output size",
        "            src_addr = record.get('src_addr', '').strip()",
        "            dst_addr = record.get('dst_addr', '').strip()",
        "            ",
        "            if src_addr:",
        "                merged_src = self.merge_ips_to_subnets(src_addr)",
        "                record['src_addr'] = merged_src",
        "            ",
        "            if dst_addr:",
        "                merged_dst = self.merge_ips_to_subnets(dst_addr)",
        "                record['dst_addr'] = merged_dst",
        "            ",
        "            # ICMP protocol doesn't need port settings"
    ]
    
    # Insert the IP merging code
    for i, code_line in enumerate(ip_merging_code):
        lines.insert(insert_index + i, code_line)
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    
    print("Successfully enabled IP subnet merging")
    return True

if __name__ == "__main__":
    enable_ip_merging()
