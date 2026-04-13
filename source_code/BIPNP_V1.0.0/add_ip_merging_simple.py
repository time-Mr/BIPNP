#!/usr/bin/env python3
"""
Add IP merging code at the correct position in set_default_values method
"""

def add_ip_merging():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    # Find the line: "record['protocol'] = protocol_mapping.get(protocol, protocol)"
    # and add IP merging code after it
    
    lines = content.split('\n')
    
    # Find the insertion point
    insert_index = -1
    for i, line in enumerate(lines):
        if "record['protocol'] = protocol_mapping.get(protocol, protocol)" in line:
            insert_index = i + 1  # Insert after this line
            break
    
    if insert_index == -1:
        print("Could not find the insertion point")
        return False
    
    # Insert IP merging code
    ip_merging_code = [
        "            ",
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
    
    for i, code_line in enumerate(ip_merging_code):
        lines.insert(insert_index + i, code_line)
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    
    print("Successfully added IP merging code")
    return True

if __name__ == "__main__":
    add_ip_merging()
