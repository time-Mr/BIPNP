#!/usr/bin/env python3
"""
Fix data extraction to clean special characters like newlines
"""

def fix_data_extraction():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # Find the line where cell value is processed and add cleaning
    for i, line in enumerate(lines):
        if "record[field_name] = str(cell_value).strip()" in line:
            # Replace with cleaned version
            lines[i] = "                    # Clean special characters from cell value"
            lines.insert(i + 1, "                    cleaned_value = str(cell_value).replace('\\n', ',').replace('\\r', '').replace('\\t', ' ').strip()")
            lines.insert(i + 2, "                    record[field_name] = cleaned_value")
            lines.insert(i + 3, "                    self.log_message(f\"DEBUG: Cleaned {field_name}: {repr(cell_value)} -> {repr(cleaned_value)}\")")
            break
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    
    print("Successfully fixed data extraction to clean special characters")
    return True

if __name__ == "__main__":
    fix_data_extraction()
