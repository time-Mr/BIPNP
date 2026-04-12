#!/usr/bin/env python3
"""
Fix the write_to_xlsx_template method completely
"""

def fix_write_template():
    file_path = "policy_processor_gui.py"
    
    # Read the file
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    lines = content.split('\n')
    
    # Find the start and end of the problematic method
    start_idx = None
    end_idx = None
    
    for i, line in enumerate(lines):
        if "def write_to_xlsx_template(self, template_file: str, records: List[Dict]):" in line:
            start_idx = i
        elif start_idx is not None and line.strip() == "def write_to_xls_template(self, template_file: str, records: List[Dict]):":
            end_idx = i
            break
    
    if start_idx is None or end_idx is None:
        print("Could not find the method boundaries")
        return False
    
    # Replace the entire method with a corrected version
    corrected_method = '''    def write_to_xlsx_template(self, template_file: str, records: List[Dict]):
        """Write data to XLSX template"""
        try:
            # Open template file
            wb = openpyxl.load_workbook(template_file)
            sheet = wb.worksheets[0]
            
            # Find the starting row for data writing (usually row 2, row 1 is header)
            start_row = 2
            
            # Read template header and map fields
            header_mapping = self.get_template_header_mapping(sheet)
            
            if not header_mapping:
                self.log_message("Could not read template header, using default mapping")
                header_mapping = self.get_default_header_mapping()
            
            self.log_message(f"Template field mapping: {header_mapping}")
            
            # Write each record
            for i, record in enumerate(records):
                row = start_row + i
                
                # Debug ICMP record field values
                if record.get('protocol', '').upper() == 'ICMP':
                    self.log_message(f"ICMP record field check: action='{record.get('action', '')}', ip_version='{record.get('ip_version', '')}'")
                    self.log_message(f"ICMP record complete fields: {record}")
                
                # Process IP addresses - standardize and merge before writing
                processed_record = record.copy()
                processed_record['src_addr'] = self.processor.normalize_and_merge_ips(record.get('src_addr', ''))
                processed_record['dst_addr'] = self.processor.normalize_and_merge_ips(record.get('dst_addr', ''))
                processed_record['src_nat'] = self.processor.normalize_and_merge_ips(record.get('src_nat', ''))
                processed_record['dst_nat'] = self.processor.normalize_and_merge_ips(record.get('dst_nat', ''))
                
                for template_field, data_field in header_mapping.items():
                    value = processed_record.get(data_field, '')
                    
                    # Special handling for description/remark field: leave empty if empty
                    if data_field == 'remark' and not value:
                        value = ''
                    
                    # Ensure source IP and destination IP fields have values
                    if data_field == 'src_addr' and not value:
                        self.log_message(f"Source address field is empty, skipping write")
                        continue
                    elif data_field == 'dst_addr' and not value:
                        self.log_message(f"Destination address field is empty, skipping write")
                        continue
                    
                    # Handle ICMP protocol no port case
                    if data_field in ['src_port', 'dst_port'] and record.get('protocol', '').upper() == 'ICMP':
                        value = ''  # ICMP protocol doesn't set port
                    
                    # Write value to sheet
                    sheet[f"{template_field}{row}"] = value
            
            # Save file
            wb.save(template_file)
            wb.close()
            
            self.log_message(f"Successfully wrote {len(records)} records to XLSX template")
            
        except Exception as e:
            self.log_message(f"Error writing XLSX template: {e}")
            raise'''
    
    # Replace the method
    new_lines = lines[:start_idx] + corrected_method.split('\n') + lines[end_idx:]
    
    # Write the file back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(new_lines))
    
    print("Successfully fixed write_to_xlsx_template method")
    return True

if __name__ == "__main__":
    fix_write_template()
