#!/usr/bin/env python3
"""
Fix indentation error in data extraction
"""

def fix_indentation():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # Fix the indentation error around line 468
    for i, line in enumerate(lines):
        if "cleaned_value = str(cell_value).replace('\\n', ',').replace('\\r', '').replace('\\t', ' ').strip()" in line:
            # Fix indentation
            lines[i] = "                    cleaned_value = str(cell_value).replace('\\n', ',').replace('\\r', '').replace('\\t', ' ').strip()"
            break
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    
    print("Successfully fixed indentation error in data extraction")
    return True

if __name__ == "__main__":
    fix_indentation()
