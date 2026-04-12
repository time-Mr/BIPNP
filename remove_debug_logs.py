#!/usr/bin/env python3
"""
Remove debug logs and fix indentation issues
"""

def remove_debug_logs():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # Remove debug log lines
    filtered_lines = []
    for line in lines:
        if "DEBUG:" in line:
            continue
        else:
            filtered_lines.append(line)
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(filtered_lines))
    
    print("Successfully removed debug logs")
    return True

if __name__ == "__main__":
    remove_debug_logs()
