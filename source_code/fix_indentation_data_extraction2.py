#!/usr/bin/env python3
"""
Fix indentation error in data extraction - proper indentation
"""

def fix_indentation():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # Fix the indentation error around lines 467-470
    for i, line in enumerate(lines):
        if "# Clean special characters from cell value" in line:
            # Fix indentation for the block
            lines[i] = "                            # Clean special characters from cell value"
            if i + 1 < len(lines):
                lines[i + 1] = "                            cleaned_value = str(cell_value).replace('\\n', ',').replace('\\r', '').replace('\\t', ' ').strip()"
            if i + 2 < len(lines):
                lines[i + 2] = "                            record[field_name] = cleaned_value"
            if i + 3 < len(lines):
                lines[i + 3] = "                            self.log_message(f\"DEBUG: Cleaned {field_name}: {repr(cell_value)} -> {repr(cleaned_value)}\")"
            break
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    
    print("Successfully fixed indentation error in data extraction")
    return True

if __name__ == "__main__":
    fix_indentation()
