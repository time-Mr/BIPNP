#!/usr/bin/env python3
"""
Add debug logging to write_to_xlsx_template method
"""

def add_debug_logging():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # Add debug logging before and after IP processing
    for i, line in enumerate(lines):
        if "# Process IP addresses - standardize and merge before writing" in line:
            # Add debug logging before IP processing
            debug_before = [
                "                # Debug: Show original IP addresses",
                "                self.log_message(f\"DEBUG: Original src_addr: {repr(record.get('src_addr', ''))}\")",
                "                self.log_message(f\"DEBUG: Original dst_addr: {repr(record.get('dst_addr', ''))}\")",
                "                "
            ]
            
            for j, debug_line in enumerate(debug_before):
                lines.insert(i + j, debug_line)
            
            # Add debug logging after IP processing
            i += len(debug_before)
            debug_after = [
                "                # Debug: Show processed IP addresses",
                "                self.log_message(f\"DEBUG: Processed src_addr: {repr(processed_record.get('src_addr', ''))}\")",
                "                self.log_message(f\"DEBUG: Processed dst_addr: {repr(processed_record.get('dst_addr', ''))}\")",
                "                "
            ]
            
            for j, debug_line in enumerate(debug_after):
                lines.insert(i + 2 + j, debug_line)
            break
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    
    print("Successfully added debug logging to write_to_xlsx_template")
    return True

if __name__ == "__main__":
    add_debug_logging()
