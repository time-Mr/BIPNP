#!/usr/bin/env python3
"""
Move IP merging code to the correct position in set_default_values method
"""

def move_ip_merging():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # Remove all IP merging related lines
    filtered_lines = []
    skip_patterns = [
        "IP subnet merging to reduce output size",
        "src_addr = record.get('src_addr', '').strip()",
        "dst_addr = record.get('dst_addr', '').strip()",
        "if src_addr:",
        "merged_src = self.merge_ips_to_subnets(src_addr)",
        "record['src_addr'] = merged_src",
        "if dst_addr:",
        "merged_dst = self.merge_ips_to_subnets(dst_addr)",
        "record['dst_addr'] = merged_dst"
    ]
    
    for line in lines:
        should_skip = False
        for pattern in skip_patterns:
            if pattern in line:
                should_skip = True
                break
        if not should_skip:
            filtered_lines.append(line)
    
    # Find the correct insertion point (after protocol processing, before ICMP processing)
    insert_index = -1
    for i, line in enumerate(filtered_lines):
        if "ICMP" in line and "protocol" in line and ("port" in line or "port" in line):
            insert_index = i
            break
    
    if insert_index == -1:
        print("Could not find the correct location to insert IP merging")
        return False
    
    # Prepare the IP merging code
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
        "            "
    ]
    
    # Insert the IP merging code at the correct position
    for i, code_line in enumerate(ip_merging_code):
        filtered_lines.insert(insert_index + i, code_line)
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(filtered_lines))
    
    print("Successfully moved IP merging to correct position")
    return True

if __name__ == "__main__":
    move_ip_merging()
