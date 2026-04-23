#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
智能策略单处理器 - 优化版本
基于智能处理器，支持多种策略单格式的精准数据提取和输出
"""

import os
import re
import ipaddress
from typing import Dict, List, Tuple, Optional
import openpyxl
from datetime import datetime
import yaml
import logging

# 设置日志
logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(message)s', datefmt='%H:%M:%S')
logger = logging.getLogger(__name__)

class SmartPolicyProcessor:
    """智能策略单处理器"""
    
    def __init__(self, gui_callback=None):
        # 获取项目根目录
        self.project_root = os.path.dirname(os.path.abspath(__file__))
        self.config = self.load_config()
        self.vpc_mapping = {}
        self.processed_files = []
        self.gui_callback = gui_callback
        self.log_message("初始化智能策略单处理器")
    
    def log_message(self, message):
        """统一的日志输出"""
        logger.info(message)
    
    def load_config(self) -> Dict:
        """加载配置"""
        return {
            # 多种表头格式映射
            'header_patterns': {
                'standard': {
                    '访问方向': 'direction',
                    '源地址': 'src_addr',
                    '源地址（内网）': 'src_addr',
                    '主机地址': 'src_addr',
                    '源地址对应的映射IP': 'src_nat',
                    '源地址对应的映射IP（承载网）': 'src_nat',
                    '源端口': 'src_port',
                    '目的地址': 'dst_addr',
                    '目的地址（内网）': 'dst_addr',
                    '目的地址对应的映射IP': 'dst_nat',
                    '目的地址对应的映射IP（承载网）': 'dst_nat',
                    '目的端口': 'dst_port',
                    '传输层协议': 'protocol',
                    '传输层协议（tcp/udp）': 'protocol',
                    '应用层协议': 'app_protocol',
                    '策略用途': 'remark',
                    '网络类型': 'network_type',
                    'vpc名称': 'vpc_name',
                    'vpc网段': 'vpc_cidr',
                    '类别': 'category',
                    '描述': 'description',
                    '资源池/pod': 'resource_pool'
                },
                'simple': {
                    '方向': 'direction',
                    '源地址': 'src_addr',
                    '源地址对应': 'src_addr',
                    '目的地址': 'dst_addr',
                    '目的地址对应': 'dst_addr',
                    '源端口': 'src_port',
                    '目的端口': 'dst_port',
                    '协议': 'protocol'
                }
            },
            
            # 必需字段
            'required_fields': ['src_addr', 'dst_addr', 'protocol'],
            
            # 可选字段
            'optional_fields': ['src_nat', 'dst_nat', 'src_port', 'dst_port', 'remark', 'network_type', 'vpc_name'],
            
            # 默认值
            'default_values': {
                'src_port': '1:65535',
                'dst_port': '1:65535',
                'protocol': 'TCP',
                'action': 'ALLOW',
                'ip_version': 'V4'
            },
            
            # 协议标准化
            'protocol_mapping': {
                'tcp': 'TCP',
                'udp': 'UDP',
                'icmp': 'ICMP',
                'http': 'TCP',
                'https': 'TCP',
                'ftp': 'TCP',
                'ssh': 'TCP'
            },
            
            # 端口解析模式
            'port_patterns': [
                r'(\d+)\s*[-~到]\s*(\d+)',  # 80-443, 80~443, 80到443
                r'(\d+)',                   # 单个端口
                r'any|any|ANY',             # any
                r'不限|不限',               # 不限
            ],
            
            # 承载网段
            'carrier_networks': [
                '10.250.0.0/16',
                '10.255.0.0/16',
                '10.254.0.0/16',
                '10.253.0.0/16',
                '10.252.0.0/16',
                '172.21.0.0/16',
            ]
        }
    
    def detect_header_row(self, sheet) -> Tuple[int, Dict[str, int]]:
        """智能检测表头行"""
        max_row = min(10, sheet.max_row)  # 只检查前10行
        max_col = min(20, sheet.max_column)  # 只检查前20列
        
        best_row = 0
        best_mapping = {}
        best_score = 0
        
        for row in range(1, max_row + 1):
            mapping = {}
            score = 0
            
            # 检查这一行的每个单元格
            for col in range(1, max_col + 1):
                cell_val = sheet.cell(row=row, column=col).value
                if not cell_val or not isinstance(cell_val, str):
                    continue
                
                cell_text = cell_val.strip().replace('\n', '').replace(' ', '')
                
                # 尝试匹配所有可能的表头模式
                for pattern_dict in self.config['header_patterns'].values():
                    for header_text, field_name in pattern_dict.items():
                        header_clean = header_text.replace('（）', '').replace('()', '').strip()
                        
                        # 精确匹配或包含匹配
                        if (header_clean == cell_text or 
                            header_clean in cell_text or 
                            cell_text in header_clean):
                            
                            # 避免重复映射
                            if field_name not in mapping:
                                mapping[field_name] = col
                                score += 1
                                break
            
            # 如果这一行匹配的字段更多，则认为是更好的表头行
            if score > best_score and score >= 3:  # 至少匹配3个字段
                best_score = score
                best_mapping = mapping
                best_row = row
                
                # 如果找到了足够的列，可以提前停止
                if best_score >= 5:  # 找到5个以上字段就认为是好的表头
                    break
        
        if best_score < 3:
            self.log_message(f"❌ 未找到合适的表头行，仅匹配到 {best_score} 个字段")
            return 0, {}
        
        self.log_message(f"✅ 检测到表头行: 第{best_row}行，匹配 {best_score} 个字段")
        return best_row, best_mapping
    
    def parse_cell_value(self, cell_value, field_name: str) -> str:
        """解析单元格值"""
        if cell_value is None:
            return ''
        
        if isinstance(cell_value, (int, float)):
            return str(cell_value)
        
        text = str(cell_value).strip()
        
        # 根据字段类型进行特殊处理
        if field_name in ['src_addr', 'dst_addr', 'src_nat', 'dst_nat']:
            return self.normalize_ip_addresses(text)
        elif field_name in ['src_port', 'dst_port']:
            return self.parse_port_range(text)
        elif field_name == 'protocol':
            return self.normalize_protocol(text)
        else:
            return text
    
    def normalize_ip_addresses(self, ip_text: str) -> str:
        """标准化IP地址格式"""
        if not ip_text or ip_text.lower() in ['any', '不限', '-']:
            return ''
        
        # 统一分隔符
        ip_text = ip_text.replace('\n', ',').replace('、', ',').replace('，', ',')
        
        # 分割并清理
        ips = [ip.strip() for ip in ip_text.split(',') if ip.strip()]
        
        # 验证和标准化每个IP
        valid_ips = []
        for ip in ips:
            # 处理IP范围
            if '-' in ip and not ip.startswith('-'):
                try:
                    start, end = ip.split('-', 1)
                    start_ip = ipaddress.IPv4Address(start.strip())
                    end_ip = ipaddress.IPv4Address(end.strip())
                    
                    if start_ip <= end_ip:
                        cidrs = ipaddress.summarize_address_range(start_ip, end_ip)
                        valid_ips.extend([str(cidr) for cidr in cidrs])
                except:
                    # 如果解析失败，当作单个IP处理
                    try:
                        ipaddress.IPv4Address(ip.strip())
                        valid_ips.append(ip.strip())
                    except:
                        continue
            else:
                # 单个IP或CIDR
                try:
                    if '/' in ip:
                        network = ipaddress.IPv4Network(ip.strip(), strict=False)
                        valid_ips.append(str(network))
                    else:
                        addr = ipaddress.IPv4Address(ip.strip())
                        valid_ips.append(str(addr))
                except:
                    continue
        
        return ','.join(sorted(set(valid_ips)))
    
    def parse_port_range(self, port_str: str) -> str:
        """解析端口范围格式"""
        try:
            if not port_str or port_str.strip() == '':
                return '1:65535'
            
            port_str = port_str.strip()
            
            # 检查是否是范围格式
            for pattern in self.config['port_patterns']:
                match = re.search(pattern, port_str, re.IGNORECASE)
                if match:
                    if pattern == r'(\d+)\s*[-~到]\s*(\d+)':
                        start, end = match.groups()
                        if start == end:
                            return start  # 单个端口
                        else:
                            return f"{start}:{end}"  # 端口范围
                    elif pattern == r'(\d+)':
                        return match.group(1)  # 单个端口
                    else:
                        return '1:65535'  # any或不限
            
            # 检查是否是单个数字
            try:
                port_num = int(port_str)
                return str(port_num)
            except ValueError:
                pass
            
            # 如果都无法解析，返回默认值
            self.log_message(f"⚠️ 无法解析端口格式: '{port_str}'，使用默认值")
            return '1:65535'
            
        except Exception as e:
            self.log_message(f"❌ 解析端口范围时出错: {e}")
            return '1:65535'
    
    def normalize_protocol(self, protocol_text: str) -> str:
        """标准化协议"""
        if not protocol_text:
            return self.config['default_values']['protocol']
        
        protocol = protocol_text.strip().lower()
        return self.config['protocol_mapping'].get(protocol, protocol.upper())
    
    def detect_highlighted_cells(self, sheet) -> List[Tuple[int, int]]:
        """检测标黄单元格"""
        highlighted = []
        for row in range(1, sheet.max_row + 1):
            for col in range(1, sheet.max_column + 1):
                cell = sheet.cell(row=row, column=col)
                try:
                    # 检查填充颜色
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
        
        self.log_message(f"🟨 发现标黄行: {sorted(highlighted_rows)}")
        
        # 从表头行的下一行开始，逐行检查数据
        for row in range(header_row + 1, sheet.max_row + 1):
            row_data = {}
            has_data = False
            has_required_data = False
            
            # 检查这一行是否包含数据
            for field_name, col_idx in col_mapping.items():
                cell_value = sheet.cell(row=row, column=col_idx).value
                parsed_value = self.parse_cell_value(cell_value, field_name)
                row_data[field_name] = parsed_value
                
                if parsed_value:
                    has_data = True
                    
                    # 检查是否有必需的数据
                    if field_name in self.config['required_fields']:
                        has_required_data = True
            
            # 只处理有必需数据的行，且优先处理标黄的行
            if has_required_data and (row in highlighted_rows or not highlighted_rows):
                # 设置默认值
                for field, default_val in self.config['default_values'].items():
                    if field not in row_data or not row_data[field]:
                        row_data[field] = default_val
                
                # 特殊处理：确保源地址和目的地址都有值
                if not row_data.get('src_addr') or not row_data.get('dst_addr'):
                    continue  # 跳过缺少必需IP地址的记录
                
                data_rows.append(row_data)
                self.log_message(f"✅ 接受行{row}: src={row_data.get('src_addr')}, dst={row_data.get('dst_addr')}")
        
        return data_rows
    
    def match_ip_to_vpc(self, ip_addr: str) -> Tuple[str, str]:
        """匹配IP到VPC"""
        if not ip_addr:
            return '默认业务系统', '默认VPC'
        
        # 处理多个IP地址，优先使用第一个有效IP
        ips = [ip.strip() for ip in ip_addr.split(',') if ip.strip()]
        
        for ip in ips:
            # 处理CIDR格式
            if '/' in ip:
                try:
                    network = ipaddress.IPv4Network(ip, strict=False)
                    # 对于CIDR，使用网络地址进行匹配
                    network_addr = str(network.network_address)
                    if network_addr in self.vpc_mapping:
                        return self.vpc_mapping[network_addr], self.vpc_mapping[network_addr]
                except:
                    continue
            else:
                # 单个IP匹配
                try:
                    addr = ipaddress.IPv4Address(ip)
                    
                    # 精确匹配
                    if ip in self.vpc_mapping:
                        return self.vpc_mapping[ip], self.vpc_mapping[ip]
                    
                    # CIDR范围匹配
                    for subnet, vpc in self.vpc_mapping.items():
                        if '/' in subnet:
                            try:
                                subnet_network = ipaddress.IPv4Network(subnet, strict=False)
                                if addr in subnet_network:
                                    return vpc, vpc
                            except:
                                continue
                except:
                    continue
        
        return '默认业务系统', '默认VPC'
    
    def find_peer_carrier_network(self, peer_ip: str) -> str:
        """查找对端IP的承载网信息"""
        try:
            if not peer_ip:
                return ''
            
            # 1. 首先检查对端IP是否在VPC映射表中
            business_system, vpc_name = self.match_ip_to_vpc(peer_ip)
            if vpc_name and vpc_name != '默认VPC':
                self.log_message(f"✅ 对端IP {peer_ip} 匹配到VPC: {vpc_name}")
                return vpc_name
            
            # 2. 如果没有匹配到VPC，检查是否是映射地址（承载网格式）
            try:
                ip_obj = ipaddress.IPv4Address(peer_ip.split(',')[0].strip())  # 处理多个IP的情况
                
                # 检查是否是常见的承载网段
                for carrier_net in self.config['carrier_networks']:
                    network = ipaddress.IPv4Network(carrier_net, strict=False)
                    if ip_obj in network:
                        network_name = f"承载网-{network.network_address}/{network.prefixlen}"
                        self.log_message(f"✅ 对端IP {peer_ip} 属于承载网段: {network_name}")
                        return network_name
                        
            except (ipaddress.AddressValueError, ValueError):
                pass
            
            # 3. 如果都没匹配到，返回原IP作为标识
            self.log_message(f"⚠️ 对端IP {peer_ip} 未找到承载网信息，使用原IP")
            return peer_ip
            
        except Exception as e:
            self.log_message(f"❌ 查找对端承载网时出错: {e}")
            return ''
    
    def process_carrier_network_mapping(self, record: Dict) -> Dict:
        """处理承载网映射：当网络类型为承载网时，查找对端IP的承载网信息"""
        try:
            # 获取本端标黄的内网IP对应的VPC名称
            local_vpc = record.get('vpc_name', '')
            
            # 获取对端IP地址
            if record.get('src_addr') and record.get('dst_addr'):
                # 如果源地址和目的地址都存在，需要确定哪个是本端，哪个是对端
                src_addr = record.get('src_addr', '')
                dst_addr = record.get('dst_addr', '')
                
                # 检查源地址是否匹配当前VPC
                src_in_vpc = self.is_ip_in_vpc(src_addr, local_vpc)
                dst_in_vpc = self.is_ip_in_vpc(dst_addr, local_vpc)
                
                if src_in_vpc and not dst_in_vpc:
                    # 源地址是本端，目的地址是对端
                    peer_ip = dst_addr
                elif dst_in_vpc and not src_in_vpc:
                    # 目的地址是本端，源地址是对端
                    peer_ip = src_addr
                else:
                    # 都匹配或都不匹配，默认使用目的地址作为对端
                    peer_ip = dst_addr
                
                # 查找对端IP的承载网信息
                peer_carrier_network = self.find_peer_carrier_network(peer_ip)
                if peer_carrier_network:
                    record['dst_carrier_network'] = peer_carrier_network
                    self.log_message(f"✅ 找到对端承载网: {peer_carrier_network}")
                else:
                    record['dst_carrier_network'] = ''
                    self.log_message(f"⚠️ 未找到对端IP {peer_ip} 的承载网信息")
            
            return record
            
        except Exception as e:
            self.log_message(f"❌ 处理承载网映射时出错: {e}")
            record['dst_carrier_network'] = ''
            return record
    
    def is_ip_in_vpc(self, ip_addr: str, vpc_name: str) -> bool:
        """检查IP是否属于指定VPC"""
        if not ip_addr or not vpc_name or vpc_name == '默认VPC':
            return False
        
        try:
            ips = [ip.strip() for ip in ip_addr.split(',') if ip.strip()]
            for ip in ips:
                if '/' in ip:
                    network = ipaddress.IPv4Network(ip, strict=False)
                    network_addr = str(network.network_address)
                    if network_addr in self.vpc_mapping and self.vpc_mapping[network_addr] == vpc_name:
                        return True
                else:
                    addr = ipaddress.IPv4Address(ip)
                    for subnet, vpc in self.vpc_mapping.items():
                        if vpc == vpc_name and '/' in subnet:
                            try:
                                subnet_network = ipaddress.IPv4Network(subnet, strict=False)
                                if addr in subnet_network:
                                    return True
                            except:
                                continue
        except:
            return False
    
    def generate_rule_name(self, record: Dict, vpc_name: str, index: int) -> str:
        """生成规则名称"""
        time_str = datetime.now().strftime("%y%m%d")
        return f"{time_str}-wz-pl-{index}"
    
    def process_file(self, file_path: str) -> Dict[str, List[Dict]]:
        """处理单个文件"""
        self.log_message(f"📁 处理文件: {os.path.basename(file_path)}")
        
        try:
            wb = openpyxl.load_workbook(file_path, data_only=False)
            sheet = wb.active
            
            # 检测表头
            header_row, col_mapping = self.detect_header_row(sheet)
            if header_row == 0:
                self.log_message(f"❌ 表头定位失败，跳过文件")
                return {}
            
            self.log_message(f"📋 字段映射: {col_mapping}")
            
            # 提取数据行
            data_rows = self.extract_data_rows(sheet, header_row, col_mapping)
            self.log_message(f"📊 提取到 {len(data_rows)} 条数据")
            
            # 处理每条记录
            processed_records = []
            for i, row_data in enumerate(data_rows):
                # 匹配VPC
                business_system, vpc_name = self.match_ip_to_vpc(row_data.get('src_addr', ''))
                
                # 生成规则名称
                rule_name = self.generate_rule_name(row_data, vpc_name, i + 1)
                
                # 构建记录
                record = {
                    'name': rule_name,
                    'vpc_name': vpc_name,
                    'business_system': business_system,
                    'remark': row_data.get('remark', ''),
                    'src_addr': row_data.get('src_addr', ''),
                    'dst_addr': row_data.get('dst_addr', ''),
                    'src_port': row_data.get('src_port', '1:65535'),
                    'dst_port': row_data.get('dst_port', '1:65535'),
                    'protocol': row_data.get('protocol', 'TCP'),
                    'action': 'ALLOW',
                    'ip_version': 'V4',
                    'network_type': row_data.get('network_type', ''),
                    'src_nat': row_data.get('src_nat', ''),
                    'dst_nat': row_data.get('dst_nat', ''),
                }
                
                # 处理承载网映射
                if record.get('network_type') == '承载网':
                    record = self.process_carrier_network_mapping(record)
                
                processed_records.append(record)
            
            wb.close()
            
            # 按业务系统分组
            grouped_records = {}
            for record in processed_records:
                business_system = record['business_system']
                if business_system not in grouped_records:
                    grouped_records[business_system] = []
                grouped_records[business_system].append(record)
            
            self.log_message(f"✅ 处理完成，生成 {len(processed_records)} 条记录")
            return grouped_records
            
        except Exception as e:
            self.log_message(f"❌ 处理文件失败: {e}")
            return {}
    
    def load_vpc_mapping(self, mapping_file: str = "网段与名称映射表.xlsx"):
        """加载VPC映射表"""
        try:
            # 构建完整的文件路径
            if not os.path.isabs(mapping_file):
                mapping_file = os.path.join(self.project_root, mapping_file)
            
            # 如果文件不存在，尝试在templates目录中查找
            if not os.path.exists(mapping_file):
                mapping_file = os.path.join(self.project_root, "templates", os.path.basename(mapping_file))
            
            if not os.path.exists(mapping_file):
                self.log_message(f"⚠️ VPC映射文件不存在: {mapping_file}")
                return
            
            wb = openpyxl.load_workbook(mapping_file, data_only=True)
            sheet = wb.active
            
            self.vpc_mapping = {}
            for row in range(2, sheet.max_row + 1):  # 从第2行开始
                subnet = sheet.cell(row=row, column=1).value
                vpc_name = sheet.cell(row=row, column=2).value
                
                if subnet and vpc_name:
                    self.vpc_mapping[str(subnet)] = str(vpc_name)
            
            wb.close()
            self.log_message(f"✅ 加载VPC映射表，共 {len(self.vpc_mapping)} 条记录")
            
        except Exception as e:
            self.log_message(f"❌ 加载VPC映射表失败: {e}")
    
    def write_to_template(self, records: List[Dict], template_path: str, output_dir: str):
        """写入模板文件"""
        try:
            # 处理相对路径
            if not os.path.isabs(template_path):
                template_path = os.path.join(self.project_root, template_path)
            if not os.path.isabs(output_dir):
                output_dir = os.path.join(self.project_root, output_dir)
            
            # 创建输出目录
            os.makedirs(output_dir, exist_ok=True)
            
            # 生成带时间戳的输出文件名
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            template_name = os.path.basename(template_path)
            base_name, ext = os.path.splitext(template_name)
            output_file = os.path.join(output_dir, f"{base_name}_{timestamp}{ext}")
            
            # 复制模板
            import shutil
            shutil.copy2(template_path, output_file)
            
            # 写入数据
            wb = openpyxl.load_workbook(output_file)
            sheet = wb.active
            
            # 找到最后一行
            last_row = sheet.max_row
            
            # 字段映射（根据模板格式调整）
            field_mapping = {
                'A': 'vpc_name',
                'B': 'name', 
                'C': 'remark',
                'D': 'src_addr',
                'E': 'dst_addr',
                'F': 'src_port',
                'G': 'dst_port',
                'H': 'protocol',
                'I': 'action',
                'J': 'ip_version',
                'K': 'dst_carrier_network'  # 对端承载网（如果有）
            }
            
            # 写入记录
            for i, record in enumerate(records):
                row = last_row + i + 1
                for col_letter, field_name in field_mapping.items():
                    value = record.get(field_name, '')
                    if value:
                        sheet[f"{col_letter}{row}"] = value
            
            wb.save(output_file)
            wb.close()
            
            self.log_message(f"✅ 生成输出文件: {output_file}")
            
        except Exception as e:
            self.log_message(f"❌ 写入模板失败: {e}")
    
    def process_all_files(self, policy_dir: str, output_dir: str = "处理结果"):
        """处理所有策略单文件"""
        self.log_message("🚀 开始智能策略单处理")
        
        # 加载VPC映射
        self.load_vpc_mapping()
        
        # 查找所有Excel文件
        excel_files = [f for f in os.listdir(policy_dir) if f.endswith(('.xlsx', '.xls'))]
        
        if not excel_files:
            self.log_message("❌ 未找到Excel文件")
            return
        
        self.log_message(f"📁 找到 {len(excel_files)} 个文件")
        
        # 处理每个文件
        all_records = {}
        for filename in excel_files:
            file_path = os.path.join(policy_dir, filename)
            file_records = self.process_file(file_path)
            
            # 合并记录
            for business_system, records in file_records.items():
                if business_system not in all_records:
                    all_records[business_system] = []
                all_records[business_system].extend(records)
        
        # 写入模板
        templates = {
            '苏研': "templates/苏研模板.xlsx",
            '思特奇': "templates/思特奇模板.xlsx"
        }
        
        for business_system, records in all_records.items():
            if not records:
                continue
            
            # 查找匹配的模板
            template_found = False
            for template_name, template_path in templates.items():
                full_template_path = os.path.join(self.project_root, template_path)
                if os.path.exists(full_template_path):
                    self.write_to_template(records, full_template_path, output_dir)
                    template_found = True
                    break
            
            if not template_found:
                self.log_message(f"⚠️ 未找到业务系统 '{business_system}' 的模板")
        
        self.log_message(f"🎉 处理完成！结果保存在 '{output_dir}' 目录")

if __name__ == "__main__":
    processor = SmartPolicyProcessor()
    processor.process_all_files("策略单")
