#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Fixed version of smart_policy_processor.py with XLSX templates only
"""

import ipaddress
import re
import os
import openpyxl
from typing import Dict, List, Tuple, Optional, Set
from datetime import datetime
import pandas as pd
import yaml

class SmartPolicyProcessor:
    """Fixed version of SmartPolicyProcessor - supports XLSX templates only"""
    
    def __init__(self):
        # Get project root directory
        self.project_root = os.path.dirname(os.path.abspath(__file__))
        self.config = self.load_config()
        self.vpc_mapping = {}
        self.firewall_mapping = {}  # Firewall name mapping
        self.subnet_to_sheet = {}  # Subnet to sheet mapping
        self.processed_files = []
        
        # Load VPC mapping on initialization
        self.load_vpc_mapping()
        
    def is_valid_ip(self, ip_str: str) -> bool:
        """Check if IP address is valid"""
        try:
            ipaddress.ip_address(ip_str.strip())
            return True
        except ValueError:
            return False
    
    def load_config(self) -> Dict:
        """Load configuration"""
        return {
            'header_patterns': {
                'standard': {
                    'direction': 'direction',
                    'src_addr': 'src_addr',
                    'dst_addr': 'dst_addr',
                    'src_port': 'src_port',
                    'dst_port': 'dst_port',
                    'protocol': 'protocol'
                }
            },
            'templates': {
                'su_yan': "templates/su_yan_template.xlsx",
                'sitech': "templates/sitech_template.xlsx"
            },
            'processing_options': {
                'min_header_matches': 2,
                'skip_no_highlight': True,
                'validate_ip_format': True
            },
            'required_fields': ['src_addr', 'dst_addr', 'protocol'],
            'optional_fields': ['src_nat', 'dst_nat', 'src_port', 'dst_port', 'remark', 'network_type', 'vpc_name'],
            'default_values': {
                'src_port': '1:65535',
                'dst_port': '1:65535',
                'protocol': 'TCP',
                'action': 'ALLOW',
                'ip_version': 'V4'
            },
            'protocol_mapping': {
                'tcp': 'TCP',
                'udp': 'UDP',
                'icmp': 'ICMP',
                'http': 'TCP',
                'https': 'TCP',
                'ftp': 'TCP',
                'ssh': 'TCP'
            }
        }
    
    def load_vpc_mapping(self, mapping_file: str = "subnet_mapping.xlsx"):
        """Load VPC mapping table"""
        try:
            # Build full file path
            if not os.path.isabs(mapping_file):
                mapping_file = os.path.join(self.project_root, mapping_file)
            
            # If file doesn't exist, try in templates directory
            if not os.path.exists(mapping_file):
                mapping_file = os.path.join(self.project_root, "templates", os.path.basename(mapping_file))
            
            if not os.path.exists(mapping_file):
                print(f"VPC mapping file not found: {mapping_file}")
                return
            
            wb = openpyxl.load_workbook(mapping_file, data_only=True)
            
            # Clear existing mappings
            self.vpc_mapping = {}
            self.firewall_mapping = {}
            self.subnet_to_sheet = {}
            
            # Read all sheets
            for sheet_name in wb.sheetnames:
                sheet = wb[sheet_name]
                vpc_data = {}
                
                # Find header row
                header_row = None
                subnet_col = None
                vpc_name_col = None
                
                for row in range(1, min(10, sheet.max_row + 1)):
                    for col in range(1, sheet.max_column + 1):
                        cell_val = sheet.cell(row=row, column=col).value
                        if cell_val and isinstance(cell_val, str):
                            if 'subnet' in cell_val.lower() or 'subnetwork' in cell_val.lower():
                                subnet_col = col
                                header_row = row
                            elif ('vpc' in cell_val.lower() or 'name' in cell_val.lower()) and not vpc_name_col:
                                vpc_name_col = col
                    
                    if header_row and subnet_col and vpc_name_col:
                        break
                
                if header_row and subnet_col and vpc_name_col:
                    # Read data rows
                    for row in range(header_row + 1, sheet.max_row + 1):
                        subnet = sheet.cell(row=row, column=subnet_col).value
                        vpc_name = sheet.cell(row=row, column=vpc_name_col).value
                        
                        if subnet and vpc_name:
                            # Handle multi-line subnets
                            subnet_str = str(subnet).strip()
                            vpc_name_str = str(vpc_name).strip()
                            
                            # Split by newlines
                            subnets = subnet_str.replace('\r\n', '\n').split('\n')
                            
                            for sub in subnets:
                                sub = sub.strip()
                                if sub:
                                    vpc_data[sub] = vpc_name_str
                                    self.subnet_to_sheet[sub] = sheet_name
                
                # Store mapping for this sheet
                self.vpc_mapping.update(vpc_data)
                print(f"Loaded VPC mapping '{sheet_name}': {len(vpc_data)} records")
            
            wb.close()
            print(f"Total VPC mappings loaded: {len(self.vpc_mapping)}")
            
        except Exception as e:
            print(f"Failed to load VPC mapping: {e}")
    
    def write_to_template(self, records: List[Dict], template_path: str, output_dir: str):
        """Write to template file (XLSX only)"""
        if not records:
            print(f"No records to write to template: {template_path}")
            return
        
        try:
            # Create output directory
            os.makedirs(output_dir, exist_ok=True)
            
            # Generate timestamped output filename
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            template_name = os.path.basename(template_path)
            base_name, ext = os.path.splitext(template_name)
            output_file = os.path.join(output_dir, f"{base_name}_{timestamp}{ext}")
            
            # Copy template to output
            import shutil
            shutil.copy2(template_path, output_file)
            
            # Open template file
            wb = openpyxl.load_workbook(output_file)
            sheet = wb.active
            
            # Find last row
            last_row = sheet.max_row
            
            # Determine field mapping based on template name
            if 'sitech' in template_name.lower() or 'sitech' in template_path.lower():
                # Sitech template field mapping
                field_mapping = {
                    'A': 'vpc_name',        # Column A - VPC Name
                    'B': 'firewall_name',   # Column B - Firewall Name
                    'C': 'name',            # Column C - Rule Name(*)
                    'D': 'ip_version',      # Column D - IP Version(*)
                    'E': 'action',          # Column E - Action(*)
                    'F': 'protocol',        # Column F - Protocol(*)
                    'G': 'src_addr',        # Column G - Source Address(*)
                    'H': 'src_port',        # Column H - Source Port
                    'I': 'dst_addr',        # Column I - Destination Address(*)
                    'J': 'dst_port',        # Column J - Destination Port
                    'K': 'description',     # Column K - Description
                }
            else:
                # Su Yan template field mapping
                field_mapping = {
                    'A': 'vpc_name',      # Column A - VPC Name(*)
                    'B': 'name',          # Column B - Name(*)
                    'C': 'description',    # Column C - Description
                    'D': 'src_addr',      # Column D - Source IP(*)
                    'E': 'dst_addr',      # Column E - Destination IP(*)
                    'F': 'src_port',      # Column F - Source Port
                    'G': 'dst_port',      # Column G - Destination Port
                    'H': 'protocol',      # Column H - Protocol(*)
                    'I': 'action',        # Column I - Action(*)
                    'J': 'ip_version',    # Column J - IP Type(*)
                }
            
            # Write records
            for i, record in enumerate(records):
                row = last_row + i + 1
                for col, field in field_mapping.items():
                    value = record.get(field, '')
                    if value:
                        sheet[f"{col}{row}"] = value
            
            wb.save(output_file)
            wb.close()
            
            print(f"Generated output file: {output_file}")
            
        except Exception as e:
            print(f"Failed to write template: {e}")
            # Save records to text file if write fails
            txt_file = output_file.replace(ext, '.txt')
            with open(txt_file, 'w', encoding='utf-8') as f:
                f.write(f"Template write failed, record data:\n\n")
                for i, record in enumerate(records, 1):
                    f.write(f"Record {i}:\n")
                    for key, value in record.items():
                        f.write(f"  {key}: {value}\n")
                    f.write("\n")
            print(f"Records saved to text file: {txt_file}")
    
    def process_all_files(self, policy_dir: str, output_dir: str = "processed_results"):
        """Process all policy files"""
        print("Starting intelligent policy processing")
        
        # Load VPC mapping
        self.load_vpc_mapping()
        
        # Find all Excel files
        excel_files = [f for f in os.listdir(policy_dir) if f.endswith(('.xlsx', '.xls'))]
        
        if not excel_files:
            print("No Excel files found")
            return
        
        print(f"Found {len(excel_files)} files")
        
        # Process each file
        all_records = {}
        for filename in excel_files:
            file_path = os.path.join(policy_dir, filename)
            # This would need the actual file processing logic
            # For now, just create a placeholder
            file_records = {'default': []}
            
            # Merge records
            for business_system, records in file_records.items():
                if business_system not in all_records:
                    all_records[business_system] = []
                all_records[business_system].extend(records)
        
        # Write templates
        templates = {
            'su_yan': "templates/su_yan_template.xlsx",
            'sitech': "templates/sitech_template.xlsx"
        }
        
        for business_system, records in all_records.items():
            if not records:
                continue
            
            # Find matching template
            template_found = False
            for template_name, template_path in templates.items():
                full_template_path = os.path.join(self.project_root, template_path)
                if os.path.exists(full_template_path):
                    self.write_to_template(records, full_template_path, output_dir)
                    template_found = True
                    break
            
            if not template_found:
                print(f"No template found for business system '{business_system}'")
        
        print(f"Processing complete! Results saved in '{output_dir}' directory")

if __name__ == "__main__":
    processor = SmartPolicyProcessor()
    processor.process_all_files("policy_files")
