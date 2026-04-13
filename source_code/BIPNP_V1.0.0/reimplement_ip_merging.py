#!/usr/bin/env python3
"""
Reimplement IP merging in the correct locations
"""

def reimplement_ip_merging():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # 1. Add IP merging to set_default_values method
    for i, line in enumerate(lines):
        if "record['protocol'] = protocol_mapping.get(protocol, protocol)" in line:
            # Add IP merging after protocol processing
            ip_merging_code = [
                "            ",
                "            # IP subnet merging to reduce output size",
                "            src_addr = record.get('src_addr', '').strip()",
                "            dst_addr = record.get('dst_addr', '').strip()",
                "            ",
                "            if src_addr:",
                "                merged_src = self.merge_ips_to_subnets(src_addr)",
                "                if merged_src != src_addr:",
                "                    self.log_message(f\"IP subnet merging: {src_addr} -> {merged_src}\")",
                "                record['src_addr'] = merged_src",
                "            ",
                "            if dst_addr:",
                "                merged_dst = self.merge_ips_to_subnets(dst_addr)",
                "                if merged_dst != dst_addr:",
                "                    self.log_message(f\"IP subnet merging: {dst_addr} -> {merged_dst}\")",
                "                record['dst_addr'] = merged_dst",
                "            "
            ]
            
            for j, code_line in enumerate(ip_merging_code):
                lines.insert(i + 1 + j, code_line)
            break
    
    # 2. Fix normalize_and_merge_ips method to include IP merging
    for i, line in enumerate(lines):
        if "# 5. Return standardized IP string" in line:
            # Replace the return statement with IP merging
            lines[i] = "            # 5. Perform IP subnet merging"
            lines.insert(i + 1, "            merged_result = self.merge_ips_to_subnets(','.join(unique_ips))")
            lines.insert(i + 2, "            return merged_result")
            # Remove the original return line
            for j in range(i + 3, len(lines)):
                if "return ','.join(unique_ips)" in lines[j]:
                    del lines[j]
                    break
            break
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    
    print("Successfully reimplemented IP merging in correct locations")
    return True

if __name__ == "__main__":
    reimplement_ip_merging()
