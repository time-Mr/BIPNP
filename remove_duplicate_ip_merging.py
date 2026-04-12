#!/usr/bin/env python3
"""
Remove duplicate IP merging code from write_to_xlsx_template method
"""

def remove_duplicate_ip_merging():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # Remove duplicate IP merging code from write_to_xlsx_template method
    # Look for the pattern around line 2770-2779
    filtered_lines = []
    skip_patterns = [
        "src_addr = record.get('src_addr', '').strip()",
        "dst_addr = record.get('dst_addr', '').strip()",
        "if src_addr:",
        "merged_src = self.merge_ips_to_subnets(src_addr)",
        "record['src_addr'] = merged_src",
        "if dst_addr:",
        "merged_dst = self.merge_ips_to_subnets(dst_addr)",
        "record['dst_addr'] = merged_dst"
    ]
    
    in_duplicate_section = False
    for line in lines:
        should_skip = False
        for pattern in skip_patterns:
            if pattern in line:
                should_skip = True
                in_duplicate_section = True
                break
        
        # If we find a line that's not part of the duplicate section, we stop skipping
        if in_duplicate_section and not any(pattern in line for pattern in skip_patterns):
            in_duplicate_section = False
        
        if not should_skip or not in_duplicate_section:
            filtered_lines.append(line)
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(filtered_lines))
    
    print("Successfully removed duplicate IP merging code")
    return True

if __name__ == "__main__":
    remove_duplicate_ip_merging()
