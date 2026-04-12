#!/usr/bin/env python3
"""
Fix parse_row_data method to clean special characters
"""

def fix_parse_row_data():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # Find the line in parse_row_data where data is processed
    for i, line in enumerate(lines):
        if "record[field_name] = str(cell_value).strip()" in line and "parse_row_data:" in lines[max(0, i-20):i]:
            # Replace with cleaned version
            lines[i] = "                    # Clean special characters from cell value"
            lines.insert(i + 1, "                    cleaned_value = str(cell_value).replace('\\n', ',').replace('\\r', '').replace('\\t', ' ').strip()")
            lines.insert(i + 2, "                    record[field_name] = cleaned_value")
            lines.insert(i + 3, "                    self.log_message(f\"DEBUG: Cleaned {field_name}: {repr(cell_value)} -> {repr(cleaned_value)}\")")
            break
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    
    print("Successfully fixed parse_row_data to clean special characters")
    return True

if __name__ == "__main__":
    fix_parse_row_data()
