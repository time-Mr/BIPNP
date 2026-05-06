#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Smart Policy Processor - Refactored Version
Uses modular design for policy extraction
"""

import os
import re
import openpyxl
from typing import Dict, List, Tuple
from datetime import datetime

from header_detector import HeaderDetector
from vpc_matcher import VPCMatcher
from data_utils import (
    normalize_ip_addresses, parse_port_range, normalize_protocol,
    merge_ips_to_networks, DEFAULT_VALUES, PROTOCOL_MAPPING
)


def log(msg):
    print(msg)


class SmartPolicyProcessor:
    """智能策略单处理器 - 重构版"""

    def __init__(self, project_root: str = None):
        if project_root is None:
            project_root = os.path.dirname(os.path.abspath(__file__))
        self.project_root = project_root
        self.header_detector = HeaderDetector()
        self.vpc_matcher = VPCMatcher(project_root)
        self.vpc_matcher.load_vpc_mapping()
        self._init_counters()

    def _init_counters(self):
        self.sitech_global_counter = 0
        self.vpc_counters = {}

    def load_vpc_mapping(self, mapping_file: str = None):
        if mapping_file:
            self.vpc_matcher.load_vpc_mapping(mapping_file)
        else:
            self.vpc_matcher.load_vpc_mapping()

    def detect_header_row(self, sheet) -> Tuple[int, Dict[str, int]]:
        return self.header_detector.detect_header_row(sheet)

    def detect_highlighted_cells(self, sheet) -> List[Tuple[int, int]]:
        """检测标黄单元格"""
        highlighted = []
        for row in range(1, sheet.max_row + 1):
            for col in range(1, sheet.max_column + 1):
                cell = sheet.cell(row=row, column=col)
                try:
                    if (hasattr(cell.fill, 'start_color') and
                        cell.fill.start_color.index == 'FFFFFF00'):
                        highlighted.append((row, col))
                except:
                    continue
        return highlighted

    def extract_data_rows(self, sheet, header_row: int, col_mapping: Dict[str, int]) -> List[Dict]:
        """提取数据行"""
        data_rows = []
        highlighted_cells = self.detect_highlighted_cells(sheet)
        highlighted_rows = set(row for row, _ in highlighted_cells)

        print(f"  🔍 调试: 标黄单元格位置: {highlighted_cells}")

        for row in range(header_row + 1, sheet.max_row + 1):
            row_data = {}
            has_data = False
            has_required_data = False

            for field_name, col_idx in col_mapping.items():
                cell_value = sheet.cell(row=row, column=col_idx).value
                parsed_value = self._parse_cell_value(cell_value, field_name)
                row_data[field_name] = parsed_value

                if parsed_value:
                    has_data = True
                    if field_name in ['src_addr', 'dst_addr']:
                        has_required_data = True

            if has_data:
                print(f"  🔍 行{row}: {[(k, v) for k, v in row_data.items() if v]}")

            if has_required_data:
                for field, default_val in DEFAULT_VALUES.items():
                    if field not in row_data or not row_data[field]:
                        row_data[field] = default_val

                if not row_data.get('src_addr') or not row_data.get('dst_addr'):
                    print(f"  ⚠️ 跳过行{row}: 缺少必需的IP地址")
                    continue

                data_rows.append(row_data)
                print(f"  ✅ 接受行{row}: src={row_data.get('src_addr')}, dst={row_data.get('dst_addr')}")

        return data_rows

    def _parse_cell_value(self, cell_value, field_name: str) -> str:
        """解析单元格值"""
        if cell_value is None:
            return ''

        if isinstance(cell_value, (int, float)):
            return str(cell_value)

        text = str(cell_value).strip()

        if field_name in ['src_addr', 'dst_addr', 'src_nat', 'dst_nat']:
            return normalize_ip_addresses(text)
        elif field_name in ['src_port', 'dst_port']:
            return parse_port_range(text)
        elif field_name == 'protocol':
            return normalize_protocol(text)
        else:
            return text

    def match_ip_to_vpc(self, ip_addr: str) -> Tuple[str, str]:
        return self.vpc_matcher.match_ip_to_vpc(ip_addr)

    def get_firewall_name(self, ip_addr: str) -> str:
        return self.vpc_matcher.get_firewall_name(ip_addr)

    @property
    def firewall_mapping(self) -> Dict:
        """暴露firewall_mapping供GUI使用"""
        return self.vpc_matcher.firewall_mapping

    @property
    def vpc_data(self) -> Dict:
        """暴露vpc_data供GUI使用"""
        return {'思特奇': self.vpc_matcher.vpc_mapping}

    def generate_rule_name(self, record: Dict, vpc_name: str, index: int, business_system: str = '') -> str:
        """生成规则名称(旧接口，保持兼容)"""
        time_str = datetime.now().strftime("%Y%m%d")

        if '思特奇' in business_system:
            self.sitech_global_counter += 1
            return f"{time_str}-wz-pl-{self.sitech_global_counter}"
        else:
            clean_vpc_name = re.sub(r'[^a-zA-Z0-9]', '', vpc_name)
            if clean_vpc_name not in self.vpc_counters:
                self.vpc_counters[clean_vpc_name] = 0
            self.vpc_counters[clean_vpc_name] += 1
            return f"{time_str}-wz-pl-{self.vpc_counters[clean_vpc_name]}"

    def generate_rule_names_batch(self, records: List[Dict]) -> List[Dict]:
        """批量生成规则名称 - 在最终输出前调用

        苏研逻辑：按照VPC名称进行递增，每个VPC独立计数
        思特奇逻辑：全局递增，不随VPC名称变更而变更
        """
        time_str = datetime.now().strftime("%Y%m%d")
        self.sitech_global_counter = 0
        self.vpc_counters = {}

        for record in records:
            business_system = record.get('business_system', '')
            vpc_name = record.get('vpc_name', '默认VPC')

            if '思特奇' in business_system:
                self.sitech_global_counter += 1
                record['name'] = f"{time_str}-wz-pl-{self.sitech_global_counter}"
            else:
                clean_vpc_name = re.sub(r'[^a-zA-Z0-9]', '', vpc_name)
                if clean_vpc_name not in self.vpc_counters:
                    self.vpc_counters[clean_vpc_name] = 0
                self.vpc_counters[clean_vpc_name] += 1
                record['name'] = f"{time_str}-wz-pl-{self.vpc_counters[clean_vpc_name]}"

        return records

    def build_records(self, row_data: Dict, business_system: str, vpc_name: str) -> List[Dict]:
        """构建记录列表 - 自动处理ICMP/TCP混合端口拆分

        当端口字段同时包含ICMP和TCP端口时（如 "22,ICMP,3306,1521,1525"），
        拆分为两条记录：
        1. TCP记录: 端口 "22,3306,1521,1525"
        2. ICMP记录: 无端口
        """
        firewall_name = ''
        if '思特奇' in business_system or 'sitech' in business_system.lower():
            firewall_name = self.get_firewall_name(row_data.get('src_addr', ''))
            if not firewall_name:
                firewall_name = self.get_firewall_name(row_data.get('dst_addr', ''))

        action_value = row_data.get('action', 'ALLOW')
        if '思特奇' in business_system:
            action_value = '允许'

        network_type = row_data.get('network_type', '').strip()
        src_nat = row_data.get('src_nat', '').strip()
        dst_nat = row_data.get('dst_nat', '').strip()

        # 处理承载网
        if network_type == '承载网':
            if src_nat and not dst_nat:
                row_data['src_addr'] = src_nat
            elif dst_nat and not src_nat:
                row_data['dst_addr'] = dst_nat

        raw_dst_port = str(row_data.get('dst_port', '1:65535'))
        raw_src_port = str(row_data.get('src_port', '1:65535'))

        # 检查端口字段是否包含ICMP
        dst_has_icmp = 'ICMP' in raw_dst_port.upper()
        src_has_icmp = 'ICMP' in raw_src_port.upper()
        has_mixed_icmp = dst_has_icmp or src_has_icmp

        # 提取纯TCP/UDP端口（去除ICMP）
        def extract_non_icmp_ports(port_str: str) -> str:
            if not port_str:
                return '1:65535'
            ports = [p.strip() for p in re.split(r'[,，;、\n]', port_str) if p.strip()]
            non_icmp = [p for p in ports if p.upper() != 'ICMP']
            return ','.join(non_icmp) if non_icmp else '1:65535'

        def extract_icmp_ports(port_str: str) -> bool:
            if not port_str:
                return False
            ports = [p.strip() for p in re.split(r'[,，;、\n]', port_str) if p.strip()]
            return 'ICMP' in [p.upper() for p in ports]

        results = []

        # 目标端口包含ICMP的情况
        if dst_has_icmp:
            icmp_exists = extract_icmp_ports(raw_dst_port)
            tcp_ports = extract_non_icmp_ports(raw_dst_port)

            # 创建TCP记录
            if tcp_ports and tcp_ports != '1:65535':
                tcp_record = {
                    'name': '',
                    'vpc_name': vpc_name,
                    'business_system': business_system,
                    'description': row_data.get('remark', row_data.get('app_protocol', '')),
                    'remark': row_data.get('remark', ''),
                    'src_addr': row_data.get('src_addr', ''),
                    'dst_addr': row_data.get('dst_addr', ''),
                    'src_port': parse_port_range(raw_src_port),
                    'dst_port': parse_port_range(tcp_ports),
                    'protocol': row_data.get('protocol', 'TCP').upper() or 'TCP',
                    'action': action_value,
                    'ip_version': row_data.get('ip_version', 'V4'),
                    'network_type': row_data.get('network_type', ''),
                    'src_nat': row_data.get('src_nat', ''),
                    'dst_nat': row_data.get('dst_nat', ''),
                    'firewall_name': firewall_name,
                }
                results.append(tcp_record)

            # 创建ICMP记录
            if icmp_exists:
                icmp_record = {
                    'name': '',
                    'vpc_name': vpc_name,
                    'business_system': business_system,
                    'description': row_data.get('remark', row_data.get('app_protocol', '')),
                    'remark': row_data.get('remark', ''),
                    'src_addr': row_data.get('src_addr', ''),
                    'dst_addr': row_data.get('dst_addr', ''),
                    'src_port': '',
                    'dst_port': '',
                    'protocol': 'ICMP',
                    'action': action_value,
                    'ip_version': row_data.get('ip_version', 'V4'),
                    'network_type': row_data.get('network_type', ''),
                    'src_nat': row_data.get('src_nat', ''),
                    'dst_nat': row_data.get('dst_nat', ''),
                    'firewall_name': firewall_name,
                }
                results.append(icmp_record)

            return results

        # 源端口包含ICMP的情况
        if src_has_icmp:
            icmp_record = {
                'name': '',
                'vpc_name': vpc_name,
                'business_system': business_system,
                'description': row_data.get('remark', row_data.get('app_protocol', '')),
                'remark': row_data.get('remark', ''),
                'src_addr': row_data.get('src_addr', ''),
                'dst_addr': row_data.get('dst_addr', ''),
                'src_port': '',
                'dst_port': '',
                'protocol': 'ICMP',
                'action': action_value,
                'ip_version': row_data.get('ip_version', 'V4'),
                'network_type': row_data.get('network_type', ''),
                'src_nat': row_data.get('src_nat', ''),
                'dst_nat': row_data.get('dst_nat', ''),
                'firewall_name': firewall_name,
            }
            results.append(icmp_record)
            return results

        # 无ICMP的情况 - 协议已经是ICMP
        protocol = row_data.get('protocol', 'TCP').upper()
        if protocol == 'ICMP':
            results.append({
                'name': '',
                'vpc_name': vpc_name,
                'business_system': business_system,
                'description': row_data.get('remark', row_data.get('app_protocol', '')),
                'remark': row_data.get('remark', ''),
                'src_addr': row_data.get('src_addr', ''),
                'dst_addr': row_data.get('dst_addr', ''),
                'src_port': '',
                'dst_port': '',
                'protocol': 'ICMP',
                'action': action_value,
                'ip_version': row_data.get('ip_version', 'V4'),
                'network_type': row_data.get('network_type', ''),
                'src_nat': row_data.get('src_nat', ''),
                'dst_nat': row_data.get('dst_nat', ''),
                'firewall_name': firewall_name,
            })
            return results

        # 常规TCP/UDP记录
        results.append({
            'name': '',
            'vpc_name': vpc_name,
            'business_system': business_system,
            'description': row_data.get('remark', row_data.get('app_protocol', '')),
            'remark': row_data.get('remark', ''),
            'src_addr': row_data.get('src_addr', ''),
            'dst_addr': row_data.get('dst_addr', ''),
            'src_port': parse_port_range(raw_src_port),
            'dst_port': parse_port_range(raw_dst_port),
            'protocol': protocol,
            'action': action_value,
            'ip_version': row_data.get('ip_version', 'V4'),
            'network_type': row_data.get('network_type', ''),
            'src_nat': row_data.get('src_nat', ''),
            'dst_nat': row_data.get('dst_nat', ''),
            'firewall_name': firewall_name,
        })
        return results

    def build_record(self, row_data: Dict, business_system: str, vpc_name: str, rule_name: str) -> Dict:
        """构建单条记录(保持旧接口兼容)"""
        records = self.build_records(row_data, business_system, vpc_name)
        if records:
            records[0]['name'] = rule_name
            return records[0]
        return {
            'name': rule_name,
            'vpc_name': vpc_name,
            'business_system': business_system,
        }

    def process_file(self, file_path: str) -> Dict[str, List[Dict]]:
        """处理单个文件"""
        print(f"\n📁 处理文件: {os.path.basename(file_path)}")

        try:
            wb = openpyxl.load_workbook(file_path, data_only=False)
            sheet = wb.active

            header_row, col_mapping = self.detect_header_row(sheet)
            if header_row == 0:
                print(f"❌ 未找到表头行")
                return {}

            print(f"✅ 检测到表头行: 第{header_row}行")
            print(f"📋 字段映射: {col_mapping}")

            highlighted_cells = self.detect_highlighted_cells(sheet)
            highlighted_rows = set(row for row, _ in highlighted_cells)
            print(f"🟨 发现标黄行: {sorted(highlighted_rows)}")

            data_rows = self.extract_data_rows(sheet, header_row, col_mapping)
            print(f"📊 提取到 {len(data_rows)} 条数据")

            processed_records = []
            for i, row_data in enumerate(data_rows):
                current_row = header_row + i + 1
                row_highlighted_cols = [col for row, col in highlighted_cells if row == current_row]

                highlighted_ip_fields = []
                for col in row_highlighted_cols:
                    for field_name, field_col in col_mapping.items():
                        if col == field_col and field_name in ['src_addr', 'dst_addr']:
                            highlighted_ip_fields.append(field_name)

                if highlighted_ip_fields:
                    for ip_field in highlighted_ip_fields:
                        business_system, vpc_name = self.match_ip_to_vpc(row_data.get(ip_field, ''))
                        records = self.build_records(row_data, business_system, vpc_name)
                        for rec in records:
                            rec['highlighted_side'] = ip_field
                        processed_records.extend(records)
                else:
                    business_system, vpc_name = self.match_ip_to_vpc(row_data.get('src_addr', ''))
                    if vpc_name == '默认VPC':
                        business_system, vpc_name = self.match_ip_to_vpc(row_data.get('dst_addr', ''))
                    records = self.build_records(row_data, business_system, vpc_name)
                    processed_records.extend(records)

            # 批量生成规则名称（在最终输出阶段）
            processed_records = self.generate_rule_names_batch(processed_records)

            grouped_records = {}
            for record in processed_records:
                business_system = record['business_system']
                if business_system not in grouped_records:
                    grouped_records[business_system] = []
                grouped_records[business_system].append(record)

            print(f"✅ 处理完成，生成 {len(processed_records)} 条记录")
            return grouped_records

        except Exception as e:
            print(f"❌ 处理文件失败: {e}")
            return {}

    def aggregate_records(self, records: List[Dict]) -> List[Dict]:
        """汇总相同VPC名称、描述和协议的记录"""
        if not records:
            return []

        aggregated = {}
        for record in records:
            key = (record.get('vpc_name', ''), record.get('description', ''), record.get('protocol', ''))
            if key not in aggregated:
                aggregated[key] = {
                    'vpc_name': record.get('vpc_name', ''),
                    'description': record.get('description', ''),
                    'protocol': record.get('protocol', 'TCP'),
                    'src_ips': [],
                    'dst_ips': [],
                    'src_ports': set(),
                    'dst_ports': set(),
                    'action': record.get('action', 'ALLOW'),
                    'ip_version': record.get('ip_version', 'V4'),
                    'business_system': record.get('business_system', ''),
                }

            agg = aggregated[key]
            src_addr = record.get('src_addr', '')
            dst_addr = record.get('dst_addr', '')
            src_port = record.get('src_port', '')
            dst_port = record.get('dst_port', '')

            if src_addr:
                for ip in src_addr.split(','):
                    if ip and ip not in agg['src_ips']:
                        agg['src_ips'].append(ip)
            if dst_addr:
                for ip in dst_addr.split(','):
                    if ip and ip not in agg['dst_ips']:
                        agg['dst_ips'].append(ip)
            if src_port:
                agg['src_ports'].add(src_port)
            if dst_port:
                agg['dst_ports'].add(dst_port)

        results = []
        for key, agg in aggregated.items():
            src_ips_merged = merge_ips_to_networks(sorted(agg['src_ips']))
            dst_ips_merged = merge_ips_to_networks(sorted(agg['dst_ips']))

            result = {
                'name': '',
                'vpc_name': agg['vpc_name'],
                'description': agg['description'],
                'src_addr': ','.join(src_ips_merged),
                'dst_addr': ','.join(dst_ips_merged),
                'src_port': ':'.join(sorted(agg['src_ports'])) if agg['src_ports'] else '1:65535',
                'dst_port': ':'.join(sorted(agg['dst_ports'])) if agg['dst_ports'] else '1:65535',
                'protocol': agg['protocol'],
                'action': agg['action'],
                'ip_version': agg['ip_version'],
                'business_system': agg['business_system'],
            }
            results.append(result)

        # 批量生成规则名称
        results = self.generate_rule_names_batch(results)

        print(f"[OK] Aggregated {len(records)} records to {len(results)} records")
        return results

    def write_to_template(self, records: List[Dict], template_path: str, output_dir: str):
        """写入模板文件"""
        if not records:
            print(f"⚠️ 没有记录需要写入模板")
            return

        try:
            os.makedirs(output_dir, exist_ok=True)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            template_name = os.path.basename(template_path)
            base_name, ext = os.path.splitext(template_name)
            output_file = os.path.join(output_dir, f"{base_name}_{timestamp}{ext}")

            import shutil
            shutil.copy2(template_path, output_file)

            wb = openpyxl.load_workbook(output_file)
            sheet = wb.active
            last_row = sheet.max_row

            if '思特奇' in template_name:
                field_mapping = {
                    'A': 'vpc_name', 'B': 'firewall_name', 'C': 'name',
                    'D': 'ip_version', 'E': 'action', 'F': 'protocol',
                    'G': 'src_addr', 'H': 'src_port', 'I': 'dst_addr',
                    'J': 'dst_port', 'K': 'description',
                }
            else:
                field_mapping = {
                    'A': 'vpc_name', 'B': 'name', 'C': 'description',
                    'D': 'src_addr', 'E': 'dst_addr', 'F': 'src_port',
                    'G': 'dst_port', 'H': 'protocol', 'I': 'action',
                    'J': 'ip_version',
                }

            for i, record in enumerate(records):
                row = last_row + i + 1
                for col, field in field_mapping.items():
                    value = record.get(field, '')
                    if value:
                        sheet[f"{col}{row}"] = value

            wb.save(output_file)
            wb.close()
            print(f"✅ 生成输出文件: {output_file}")

        except Exception as e:
            print(f"❌ 写入模板失败: {e}")
            txt_file = output_file.replace(ext, '.txt')
            with open(txt_file, 'w', encoding='utf-8') as f:
                f.write(f"模板写入失败，记录数据如下:\n\n")
                for i, record in enumerate(records, 1):
                    f.write(f"记录 {i}:\n")
                    for key, value in record.items():
                        f.write(f"  {key}: {value}\n")
                    f.write("\n")
            print(f"📄 记录已保存到文本文件: {txt_file}")

    def process_all_files(self, policy_dir: str, output_dir: str = "处理结果"):
        """处理所有策略单文件"""
        print("🚀 开始智能策略单处理")

        excel_files = [f for f in os.listdir(policy_dir) if f.endswith(('.xlsx', '.xls'))]

        if not excel_files:
            print("❌ 未找到Excel文件")
            return

        print(f"📁 找到 {len(excel_files)} 个文件")

        all_records = {}
        for filename in excel_files:
            file_path = os.path.join(policy_dir, filename)
            file_records = self.process_file(file_path)

            for business_system, records in file_records.items():
                if business_system not in all_records:
                    all_records[business_system] = []
                all_records[business_system].extend(records)

        templates = {
            '苏研': "templates/苏研模板.xlsx",
            '思特奇': "templates/思特奇模板.xlsx"
        }

        for business_system, records in all_records.items():
            if not records:
                continue

            print(f"[OK] Processing {len(records)} records for {business_system}")

            aggregated_records = self.aggregate_records(records)
            print(f"[OK] After aggregation: {len(aggregated_records)} records")

            template_path = None
            if '苏研' in business_system:
                template_path = templates.get('苏研')
            elif '思特奇' in business_system:
                template_path = templates.get('思特奇')

            if template_path:
                full_template_path = os.path.join(self.project_root, template_path)
                if os.path.exists(full_template_path):
                    self.write_to_template(aggregated_records, full_template_path, output_dir)
                else:
                    print(f"⚠️ 模板文件不存在: {full_template_path}")

        print(f"\n🎉 处理完成！结果保存在 '{output_dir}' 目录")


if __name__ == "__main__":
    processor = SmartPolicyProcessor()
    processor.process_all_files("策略单")
