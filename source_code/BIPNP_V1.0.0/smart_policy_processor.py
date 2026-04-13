#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
智能策略单处理器
支持多种策略单格式的精准数据提取和输出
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
    """智能策略单处理器"""
    
    def __init__(self):
        # 获取项目根目录
        self.project_root = os.path.dirname(os.path.abspath(__file__))
        self.config = self.load_config()
        self.vpc_mapping = {}
        self.firewall_mapping = {}  # 新增：防火墙名称映射
        self.subnet_to_sheet = {}  # 新增：子网到工作表的映射
        self.processed_files = []
        
        # 初始化时加载VPC映射
        self.load_vpc_mapping()
        
    def is_valid_ip(self, ip_str: str) -> bool:
        """检查是否是有效的IP地址"""
        try:
            ipaddress.ip_address(ip_str.strip())
            return True
        except ValueError:
            return False
    
    def load_config(self) -> Dict:
       # 扩展的表头格式映射 - 与SmartHeaderDetector保持一致
        return {
            # 扩展的表头格式映射 - 与SmartHeaderDetector保持一致
            'header_patterns': {
                'standard': {
                    # 访问方向相关
                    '方向': 'direction',
                    '访问方向': 'direction',
                    '流向': 'direction',
                    '通信方向': 'direction',
                    '数据流向': 'direction',
                    '连接方向': 'direction',
                    '传输方向': 'direction',
                    '请求方向': 'direction',
                    '响应方向': 'direction',
                    '业务方向': 'direction',
                    '应用方向': 'direction',
                    '系统方向': 'direction',
                    '服务方向': 'direction',
                    '主机方向': 'direction',
                    '服务器方向': 'direction',
                    '方向（保留所在池即可，不需要可以删除）': 'direction',
                    
                    # 网络类型相关
                    '网络类型': 'network_type',
                    '网络类型(内网/承载网)': 'network_type',
                    '网络类型（内网/承载网）': 'network_type',
                    '内网/承载网': 'network_type',
                    '网络归属': 'network_type',
                    '网络': 'network_type',
                    '类型': 'network_type',
                    '网络分类': 'network_type',
                    '网络范围': 'network_type',
                    '网络区域': 'network_type',
                    '网络环境': 'network_type',
                    '网络场景': 'network_type',
                    '网络用途': 'network_type',
                    '网络功能': 'network_type',
                    '网络属性': 'network_type',
                    
                    # 源NAT相关 - 优先级更高，包含"对应"的字段优先匹配
                    'src_nat': [
                        '源地址对应的映射IP', '源地址映射IP', '源地址承载网', '源地址（承载网）', '源地址(承载网)',
                        '源IP地址（承载网）', '源IP地址(承载网)', '源地址对应的映射IP（承载网）', '源地址对应的映射IP(承载网)',
                        '源网络地址（承载网）', '源主机地址（承载网）', '源端地址（承载网）',
                        'source nat', 'src nat', '源地址NAT', '源NAT地址', '映射源地址', '承载网源地址',
                        '源地址对应的映射IP', '源地址承载网', '源承载网地址', '源映射IP',
                        '源地址公网', '源地址外网', '源地址对应\n的映射IP（承载网）', '源地址对应的\n映射IP（承载网）',
                        '源地址对应的\n映射IP(承载网）', '源地址对应的映射IP\n(承载网）',
                        '源地址对应\n的映射IP（承载网）'  # 添加带换行符的模式
                    ],
                    
                    # 源地址相关 - 只保留精确匹配，移除包含匹配
                    'src_addr': [
                        '源地址（内网）', '源地址(内网)', '源地址', '源IP', '源IP地址', '源网络地址', '源主机地址', '源端地址', '源地址IP', '源端IP', '源端IP地址',
                        'source address', 'source ip', 'src address', 'src ip', '源地址IP', '源端IP', '源端IP地址',
                        '源主机IP', '源服务器IP', '源系统IP', '源应用IP', '源服务IP'
                    ],
                    
                    # 源端口相关
                    'src_port': [
                        '源端口', '源端口号', '源端口范围', '源端口（范围）', '源端口(范围)', '本地端口', '本地端口号',
                        '到', '从'  # 添加这个文件的特殊端口字段
                    ],
                    '源端口范围': 'src_port',
                    '源端口（范围）': 'src_port',
                    '源端口(范围)': 'src_port',
                    '本地端口': 'src_port',
                    '本地端口号': 'src_port',
                    '源端端口': 'src_port',
                    '源端端口号': 'src_port',
                    '源服务端口': 'src_port',
                    '源应用端口': 'src_port',
                    '源系统端口': 'src_port',
                    '源主机端口': 'src_port',
                    '源服务器端口': 'src_port',
                    '源端口从': 'src_port',
                    '源端口到': 'src_port',
                    '从': 'src_port',  # 添加这个文件的特殊端口字段
                    
                    # 目的地址相关
                    '目的地址': 'dst_addr',
                    '目标地址': 'dst_addr',
                    '目的IP': 'dst_addr',
                    '目的IP地址': 'dst_addr',
                    '目标IP地址': 'dst_addr',
                    '目的地址（内网）': 'dst_addr',
                    
                    # 目的NAT相关
                    'dst_nat': [
                        '目的地址对应的映射IP', '目的地址对应的映射IP（承载网）', '目的地址承载网', '目的映射地址', '目的NAT地址', '目的映射', '目的转换', '目的公网地址', '目的外网地址', '目的地址映射', '目的地址转换', '目的地址NAT', '目的地址公网', '目的地址外网', '目的地址对应\n的映射IP（承载网）', '目的地址对应的\n映射IP（承载网）',
                        '目的地址对应的\n映射IP(承载网）', '目的地址对应的映射IP\n(承载网）',
                        '目的地址对应\n的映射IP（承载网）'  # 添加带换行符的模式
                    ],
                    '目的NAT地址': 'dst_nat',
                    '目的映射': 'dst_nat',
                    '目的转换': 'dst_nat',
                    '目的公网地址': 'dst_nat',
                    '目的外网地址': 'dst_nat',
                    '目的地址映射': 'dst_nat',
                    '目的地址转换': 'dst_nat',
                    '目的地址NAT': 'dst_nat',
                    '目的地址公网': 'dst_nat',
                    '目的地址外网': 'dst_nat',
                    '目的地址对应\n的映射IP（承载网）': 'dst_nat',
                    
                    # 目的端口相关
                    '目的端口': 'dst_port',
                    '目标端口': 'dst_port',
                    '目的端口号': 'dst_port',
                    '目标端口号': 'dst_port',
                    '目的端口范围': 'dst_port',
                    '目标端口范围': 'dst_port',
                    '目的端口（范围）': 'dst_port',
                    '目的端口(范围)': 'dst_port',
                    '目标端口（范围）': 'dst_port',
                    '目标端口(范围)': 'dst_port',
                    '对端端口': 'dst_port',
                    '远程端口': 'dst_port',
                    '远程端口号': 'dst_port',
                    '对端端口号': 'dst_port',
                    '目标端端口': 'dst_port',
                    '目标端端口号': 'dst_port',
                    '目的服务端口': 'dst_port',
                    '目标服务端口': 'dst_port',
                    '目的应用端口': 'dst_port',
                    '目标应用端口': 'dst_port',
                    '目的系统端口': 'dst_port',
                    '目标系统端口': 'dst_port',
                    '目的主机端口': 'dst_port',
                    '目标主机端口': 'dst_port',
                    '目的服务器端口': 'dst_port',
                    '目标服务器端口': 'dst_port',
                    '目的端口从': 'dst_port',
                    '目的端口到': 'dst_port',
                    '到': 'dst_port',
                    
                    # 协议相关
                    '协议': 'protocol',
                    '传输协议': 'protocol',
                    '网络协议': 'protocol',
                    '传输层协议': 'protocol',
                    '通信协议': 'protocol',
                    '网络层协议': 'protocol',
                    '应用协议': 'protocol',
                    '协议类型': 'protocol',
                    '协议名称': 'protocol',
                    '协议种类': 'protocol',
                    '协议格式': 'protocol',
                    '协议版本': 'protocol',
                    '传输层协议（tcp/udp）': 'protocol',
                    '传输层协议(tcp/udp)': 'protocol',
                    '应用层协议': 'app_protocol',
                    'tcp': 'protocol',
                    'udp': 'protocol',
                    'tcp/udp': 'protocol',
                    
                    # 备注相关
                    '备注': 'remark',
                    '描述': 'remark',
                    '说明': 'remark',
                    '备注信息': 'remark',
                    '注释': 'remark',
                    '策略用途': 'remark',
                    '用途说明': 'remark',
                    '业务说明': 'remark',
                    '功能说明': 'remark',
                    '应用说明': 'remark',
                    '系统说明': 'remark',
                    '服务说明': 'remark',
                    '操作说明': 'remark',
                    '需求说明': 'remark',
                    '要求说明': 'remark',
                    '目的说明': 'remark',
                    '目标说明': 'remark',
                    '作用说明': 'remark',
                    '效果说明': 'remark',
                    '结果说明': 'remark',
                    '意义说明': 'remark',
                    '重要性说明': 'remark',
                    '策略用途': 'remark',
                    
                    # VPC相关
                    'vpc名称': 'vpc_name',
                    'VPC名称': 'vpc_name',
                    '所属vpc名称': 'vpc_name',
                    '所属VPC名称': 'vpc_name',
                    'vpc网段': 'vpc_cidr',
                    'VPC网段': 'vpc_cidr',
                    'VPC名称(不知道 可以不填)': 'vpc_name',
                    'VPC名称（不知道可以不填）': 'vpc_name',
                    
                    # 动作相关
                    '动作': 'action',
                    '行为': 'action',
                    '操作': 'action',
                    '处理方式': 'action',
                    '处理动作': 'action',
                    '处理行为': 'action',
                    '策略动作': 'action',
                    '策略行为': 'action',
                    '访问动作': 'action',
                    '访问行为': 'action',
                    '网络动作': 'action',
                    '网络行为': 'action',
                    '防火墙动作': 'action',
                    '防火墙行为': 'action',
                    '安全动作': 'action',
                    '安全行为': 'action',
                    
                    # IP版本相关
                    'IP版本': 'ip_version',
                    '版本': 'ip_version',
                    'IP类型': 'ip_version',
                    '协议版本': 'ip_version',
                    '网络版本': 'ip_version',
                    'IPv4': 'ip_version',
                    'IPv6': 'ip_version',
                    'V4': 'ip_version',
                    'V6': 'ip_version',
                    'IPV4': 'ip_version',
                    'IPV6': 'ip_version',
                    
                    # 其他字段
                    '类别': 'category',
                    '描述': 'description',
                    '资源池/pod': 'resource_pool',
                    '所属资源池': 'resource_pool',
                    '资源池': 'resource_pool',
                    '业务系统名称': 'business_system',
                    '防火墙名称': 'firewall_name',
                    '规则名称': 'name',
                    '名称': 'name',
                    '规则名称(*)': 'name',
                    'IP版本(*)': 'ip_version',
                    '动作(*)': 'action',
                    '协议(*)': 'protocol',
                    '源地址(*)': 'src_addr',
                    '目的地址(*)': 'dst_addr',
                    '备注': 'remark'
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
                },
                'minimal': {
                    '源': 'src_addr',
                    '目标': 'dst_addr',
                    '源IP': 'src_addr',
                    '目标IP': 'dst_addr',
                    '源端口': 'src_port',
                    '目标端口': 'dst_port',
                    '协议': 'protocol'
                }
            },
            'templates': {
                '苏研': "templates/苏研模板.xlsx",
                '思特奇': "templates/思特奇模板.xlsx"
            },
            'processing_options': {
                'min_header_matches': 2,
                'skip_no_highlight': True,
                'validate_ip_format': True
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
            
            # 端口解析模式
            'port_patterns': [
                r'(\d+)\s*[-~到]\s*(\d+)',  # 80-443, 80~443, 80到443
                r'(\d+)',                   # 单个端口
                r'any|any|ANY',             # any
                r'不限|不限',               # 不限
            ],
            
            # 协议标准化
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
                
                cell_text = cell_val.strip().replace('\n', ' ').replace('\r', ' ')
                cell_text_clean = ''.join(cell_text.split())  # 移除多余空格但保留基本结构
                
                # 尝试匹配所有可能的表头模式
                for pattern_dict in self.config['header_patterns'].values():
                    for header_text, field_name in pattern_dict.items():
                        header_clean = header_text.replace('（）', '').replace('()', '').replace('\n', '').replace('\r', '').strip()
                        
                        # 优先匹配基础字段，但承载网字段需要特殊处理
                        is_basic_field = '对应' not in header_text and '承载网' not in header_text and '映射' not in header_text
                        
                        # 特殊处理：如果表头包含"对应"、"承载网"、"映射"，则优先匹配承载网字段
                        is_carrier_field = ('对应' in header_text or '承载网' in header_text or '映射' in header_text) and field_name in ['src_nat', 'dst_nat']
                        
                        if is_carrier_field:
                            # 承载网字段优先匹配
                            if (header_clean == cell_text or 
                                cell_text == header_clean):
                                if field_name not in mapping and col not in mapping.values():  # 避免重复映射
                                    mapping[field_name] = col
                                    score += 3  # 承载网字段精确匹配给最高分数
                                    break
                            elif (header_clean in cell_text or 
                                    cell_text in header_clean):
                                if field_name not in mapping and col not in mapping.values():  # 避免重复映射
                                    mapping[field_name] = col
                                    score += 2  # 承载网字段包含匹配给较高分数
                                    break
                        elif is_basic_field:
                            # 基础字段优先匹配
                            if (header_clean == cell_text or 
                                cell_text == header_clean):
                                if field_name not in mapping and col not in mapping.values():  # 避免重复映射
                                    mapping[field_name] = col
                                    score += 3  # 基础字段精确匹配给最高分数
                                    break
                            elif (header_clean in cell_text or 
                                    cell_text in header_clean):
                                if field_name not in mapping and col not in mapping.values():  # 避免重复映射
                                    mapping[field_name] = col
                                    score += 2  # 基础字段包含匹配给较高分数
                                    break
                        else:
                            # 包含"对应"的字段或承载网字段
                            if (header_clean == cell_text or 
                                cell_text == header_clean):
                                if field_name not in mapping and col not in mapping.values():  # 避免重复映射
                                    mapping[field_name] = col
                                    score += 1  # 包含"对应"的字段精确匹配给较低分数
                                    break
                            elif (header_clean in cell_text or 
                                    cell_text in header_clean):
                                if field_name not in mapping and col not in mapping.values():  # 避免重复映射
                                    mapping[field_name] = col
                                    score += 1  # 包含"对应"的字段包含匹配给较低分数
                                    break
            
            # 如果这一行匹配的字段更多，则认为是更好的表头行
            if score > best_score and score >= 3:  # 至少匹配3个字段
                # 检查这一行是否包含IP地址数据，如果有则优先选择
                has_ip_data = False
                for col in range(1, max_col + 1):
                    cell_val = sheet.cell(row=row, column=col).value
                    if cell_val and isinstance(cell_val, str):
                        # 检查是否包含IP地址格式
                        if ('.' in cell_val and '/' in cell_val) or self.is_valid_ip(cell_val.strip()):
                            has_ip_data = True
                            break
                
                # 如果包含IP地址，优先选择这一行
                if has_ip_data:
                    best_score = score + 10  # 给包含IP地址的行额外加分
                    best_row = row
                    best_mapping = mapping
                else:
                    best_score = score
                    best_row = row
                    best_mapping = mapping
        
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
                    
                    # 如果是连续范围，转换为CIDR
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
    
    def parse_port_range(self, port_text: str) -> str:
        """解析端口范围"""
        if not port_text or port_text.lower() in ['any', '不限', '-']:
            return self.config['default_values']['src_port']
        
        port_text = port_text.strip()
        
        # 特殊处理"1到65535"格式
        if '到' in port_text:
            # 处理"1到65535"格式
            match = re.search(r'(\d+)\s*到\s*(\d+)', port_text)
            if match:
                start, end = match.groups()
                if start == end:
                    return start
                else:
                    return f"{start}:{end}"
        
        # 特殊处理"1：65535"格式（中文冒号）
        if '：' in port_text:
            # 处理"1：65535"格式
            match = re.search(r'(\d+)\s*：\s*(\d+)', port_text)
            if match:
                start, end = match.groups()
                if start == end:
                    return start
                else:
                    return f"{start}:{end}"
        
        # 特殊处理"1:65535"格式（英文冒号）
        if ':' in port_text and port_text.count(':') == 1:
            # 处理"1:65535"格式
            match = re.search(r'(\d+)\s*:\s*(\d+)', port_text)
            if match:
                start, end = match.groups()
                if start == end:
                    return start
                else:
                    return f"{start}:{end}"
        
        # 尝试各种端口格式
        for pattern in self.config['port_patterns']:
            match = re.search(pattern, port_text, re.IGNORECASE)
            if match:
                if pattern == r'(\d+)\s*[-~到]\s*(\d+)':
                    start, end = match.groups()
                    if start == end:
                        return start
                    else:
                        return f"{start}:{end}"
                elif pattern == r'(\d+)':
                    # 单个端口号，如果不是1，直接返回；如果是1，返回默认范围
                    port_num = match.group(1)
                    if port_num == '1':
                        return self.config['default_values']['src_port']  # 返回1:65535
                    else:
                        return port_num
                else:
                    return self.config['default_values']['src_port']
        
        # 如果都不匹配，返回默认值
        return self.config['default_values']['src_port']
    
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
        
        print(f"  🔍 调试: 标黄单元格位置: {highlighted_cells}")
        
        # 从表头行的下一行开始，逐行检查数据
        for row in range(header_row + 1, sheet.max_row + 1):
            row_data = {}
            has_data = False
            has_required_data = False
            row_debug = []
            
            # 检查这一行是否包含数据
            for field_name, col_idx in col_mapping.items():
                cell_value = sheet.cell(row=row, column=col_idx).value
                parsed_value = self.parse_cell_value(cell_value, field_name)
                row_data[field_name] = parsed_value
                
                if parsed_value:
                    has_data = True
                    row_debug.append(f"{field_name}={parsed_value}")
                    
                    # 检查是否有必需的数据
                    if field_name in self.config['required_fields']:
                        has_required_data = True
            
            # 调试信息
            if has_data:
                print(f"  🔍 行{row}: {row_debug}")
            
            # 只处理有必需数据的行，且优先处理标黄的行
            if has_required_data and (row in highlighted_rows or not highlighted_rows):
                # 设置默认值
                for field, default_val in self.config['default_values'].items():
                    if field not in row_data or not row_data[field]:
                        row_data[field] = default_val
                
                # 特殊处理：确保源地址和目的地址都有值
                if not row_data.get('src_addr') or not row_data.get('dst_addr'):
                    print(f"  ⚠️ 跳过行{row}: 缺少必需的IP地址 (src={row_data.get('src_addr')}, dst={row_data.get('dst_addr')})")
                    continue  # 跳过缺少必需IP地址的记录
                
                data_rows.append(row_data)
                print(f"  ✅ 接受行{row}: src={row_data.get('src_addr')}, dst={row_data.get('dst_addr')}")
        
        return data_rows
    
    def load_vpc_mapping(self, mapping_file: str = "网段与名称映射表.xlsx"):
        """加载VPC映射表和防火墙名称映射"""
        try:
            # 构建完整的文件路径
            if not os.path.isabs(mapping_file):
                mapping_file = os.path.join(self.project_root, mapping_file)
            
            # 如果文件不存在，尝试在templates目录中查找
            if not os.path.exists(mapping_file):
                mapping_file = os.path.join(self.project_root, "templates", os.path.basename(mapping_file))
            
            if not os.path.exists(mapping_file):
                print(f"⚠️ VPC映射文件不存在: {mapping_file}")
                return
            
            wb = openpyxl.load_workbook(mapping_file, data_only=True)
            
            # 清空现有映射
            self.vpc_mapping = {}
            self.firewall_mapping = {}
            self.subnet_to_sheet = {}  # 新增：子网到工作表的映射
            
            # 遍历所有工作表
            for sheet_name in wb.sheetnames:
                sheet = wb[sheet_name]
                print(f"  加载工作表: {sheet_name}")
                
                for row in range(2, sheet.max_row + 1):
                    subnet = sheet.cell(row=row, column=1).value
                    vpc = sheet.cell(row=row, column=2).value
                    firewall = sheet.cell(row=row, column=3).value if sheet.max_column >= 3 else None
                    
                    if subnet and vpc:
                        subnet_str = str(subnet).strip()
                        vpc_str = str(vpc).strip()
                        
                        # 处理包含换行符的多个子网
                        if '\n' in subnet_str or '\r' in subnet_str:
                            # 分割多个子网
                            subnets = subnet_str.replace('\r', '').split('\n')
                            for single_subnet in subnets:
                                single_subnet = single_subnet.strip()
                                if single_subnet and '/' in single_subnet:
                                    self.vpc_mapping[single_subnet] = vpc_str
                                    self.subnet_to_sheet[single_subnet] = sheet_name
                                    print(f"    加载子网: {single_subnet} -> {vpc_str}")
                                    # 加载防火墙映射
                                    if firewall:
                                        firewall_str = str(firewall).strip()
                                        self.firewall_mapping[single_subnet] = firewall_str
                                        print(f"    加载防火墙: {single_subnet} -> {firewall_str}")
                        else:
                            # 单个子网
                            if '/' in subnet_str:
                                self.vpc_mapping[subnet_str] = vpc_str
                                self.subnet_to_sheet[subnet_str] = sheet_name
                                print(f"    加载子网: {subnet_str} -> {vpc_str}")
                                # 加载防火墙映射
                                if firewall:
                                    firewall_str = str(firewall).strip()
                                    self.firewall_mapping[subnet_str] = firewall_str
                                    print(f"    加载防火墙: {subnet_str} -> {firewall_str}")
            
            wb.close()
            print(f"✅ 加载VPC映射表，共 {len(self.vpc_mapping)} 条记录")
            if self.firewall_mapping:
                print(f"✅ 加载防火墙映射，共 {len(self.firewall_mapping)} 条记录")
            
        except Exception as e:
            print(f"❌ 加载VPC映射表失败: {e}")
    
    def match_ip_to_vpc(self, ip_addr: str) -> Tuple[str, str]:
        """匹配IP到VPC"""
        if not ip_addr:
            return '默认业务系统', '默认VPC'
        
        # 检查VPC映射是否已加载
        if not self.vpc_mapping:
            print(f"❌ VPC映射表为空，尝试重新加载...")
            self.load_vpc_mapping()
            if not self.vpc_mapping:
                print(f"❌ VPC映射表加载失败")
                return '默认业务系统', '默认VPC'
        
        # 处理多种分隔符：换行符、中文顿号、英文逗号、中文逗号
        ip_str = str(ip_addr).replace('\n', ',').replace('、', ',').replace('，', ',').replace(' ', ',')
        ips = [ip.strip() for ip in ip_str.split(',') if ip.strip()]
        
        
        for ip in ips:
            # 处理CIDR格式
            if '/' in ip:
                try:
                    network = ipaddress.IPv4Network(ip, strict=False)
                    # 对于CIDR，首先尝试精确匹配
                    if ip in self.vpc_mapping:
                        vpc_name = self.vpc_mapping[ip]
                        business_system = self.subnet_to_sheet.get(ip, '默认业务系统')
                        return business_system, vpc_name
                    
                    # 如果精确匹配失败，尝试包含匹配
                    for subnet, vpc in self.vpc_mapping.items():
                        if '/' in subnet:
                            try:
                                subnet_network = ipaddress.IPv4Network(subnet, strict=False)
                                # 检查网络包含关系
                                if network.subnet_of(subnet_network) or subnet_network.subset_of(network):
                                    business_system = self.subnet_to_sheet.get(subnet, '默认业务系统')
                                    return business_system, vpc
                            except:
                                continue
                except:
                    continue
            else:
                # 单个IP匹配
                try:
                    addr = ipaddress.IPv4Address(ip)
                    
                    # 精确匹配
                    if ip in self.vpc_mapping:
                        vpc_name = self.vpc_mapping[ip]
                        business_system = self.subnet_to_sheet.get(ip, '默认业务系统')
                        return business_system, vpc_name
                    
                    # CIDR范围匹配
                    for subnet, vpc in self.vpc_mapping.items():
                        if '/' in subnet:
                            try:
                                subnet_network = ipaddress.IPv4Network(subnet, strict=False)
                                if addr in subnet_network:
                                    business_system = self.subnet_to_sheet.get(subnet, '默认业务系统')
                                    return business_system, vpc
                            except:
                                continue
                except:
                    continue
        
        return '默认业务系统', '默认VPC'
    
    def get_firewall_name(self, ip_addr: str) -> str:
        """根据IP地址获取防火墙名称"""
        if not ip_addr:
            return ''
        
        # 处理多个IP地址，优先使用第一个有效IP
        ips = [ip.strip() for ip in ip_addr.split(',') if ip.strip()]
        
        for ip in ips:
            # 处理CIDR格式
            if '/' in ip:
                try:
                    network = ipaddress.IPv4Network(ip, strict=False)
                    # 对于CIDR，首先尝试精确匹配CIDR本身
                    if ip in self.firewall_mapping:
                        return self.firewall_mapping[ip]
                    
                    # 如果精确匹配失败，尝试网络地址匹配
                    network_addr = str(network.network_address)
                    if network_addr in self.firewall_mapping:
                        return self.firewall_mapping[network_addr]
                except:
                    continue
            else:
                # 单个IP匹配
                try:
                    addr = ipaddress.IPv4Address(ip)
                    
                    # 精确匹配
                    if ip in self.firewall_mapping:
                        return self.firewall_mapping[ip]
                    
                    # CIDR范围匹配
                    for subnet, firewall in self.firewall_mapping.items():
                        if '/' in subnet:
                            try:
                                subnet_network = ipaddress.IPv4Network(subnet, strict=False)
                                if addr in subnet_network:
                                    return firewall
                            except:
                                continue
                except:
                    continue
        
        return ''
    
    def get_firewall_name_by_vpc(self, vpc_name: str) -> str:
        """根据VPC名称获取防火墙名称"""
        if not vpc_name:
            return ''
        
        # 遍历防火墙映射，查找匹配的VPC
        for subnet, firewall in self.firewall_mapping.items():
            # 检查子网映射的VPC是否匹配
            if subnet in self.vpc_mapping:
                mapped_vpc = self.vpc_mapping[subnet]
                if mapped_vpc == vpc_name:
                    return firewall
        
        return ''
    
    def generate_rule_name(self, record: Dict, vpc_name: str, index: int, business_system: str = '') -> str:
        """生成规则名称
        
        苏研逻辑：20260412-wz-pl-1 (时间-wz-pl-根据VPC名称叠加)
        思特奇逻辑：20260412-wz-pl-1 (时间-wz-pl-全局计数器)
        """
        from datetime import datetime
        time_str = datetime.now().strftime("%Y%m%d")
        
        # 根据业务系统类型使用不同的计数逻辑
        if '思特奇' in business_system:
            # 思特奇：使用全局计数器，不看VPC名称
            if not hasattr(self, 'sitech_global_counter'):
                self.sitech_global_counter = 0
            self.sitech_global_counter += 1
            return f"{time_str}-wz-pl-{self.sitech_global_counter}"
        else:
            # 苏研等其他模板：根据VPC名称进行叠加
            # 使用VPC名称作为键来维护每个VPC的计数器
            if not hasattr(self, 'vpc_counters'):
                self.vpc_counters = {}
            
            # 清理VPC名称，只保留字母数字部分
            clean_vpc_name = re.sub(r'[^a-zA-Z0-9]', '', vpc_name)
            
            if clean_vpc_name not in self.vpc_counters:
                self.vpc_counters[clean_vpc_name] = 0
            self.vpc_counters[clean_vpc_name] += 1
            
            return f"{time_str}-wz-pl-{self.vpc_counters[clean_vpc_name]}"
    
    def process_file(self, file_path: str) -> Dict[str, List[Dict]]:
        """处理单个文件"""
        print(f"\n📁 处理文件: {os.path.basename(file_path)}")
        
        try:
            wb = openpyxl.load_workbook(file_path, data_only=False)
            sheet = wb.active
            
            # 检测表头
            header_row, col_mapping = self.detect_header_row(sheet)
            if header_row == 0:
                print(f"❌ 未找到表头行")
                return {}
            
            print(f"✅ 检测到表头行: 第{header_row}行")
            print(f"📋 字段映射: {col_mapping}")
            
            # 检测标黄单元格
            highlighted_cells = self.detect_highlighted_cells(sheet)
            highlighted_rows = set(row for row, _ in highlighted_cells)
            print(f"🟨 发现标黄行: {sorted(highlighted_rows)}")
            
            # 提取数据行
            data_rows = self.extract_data_rows(sheet, header_row, col_mapping)
            print(f"📊 提取到 {len(data_rows)} 条数据")
            
            # 处理每条记录
            processed_records = []
            for i, row_data in enumerate(data_rows):
                # 检查是否需要为标黄的IP生成多条记录
                current_row = header_row + i + 1
                row_highlighted_cols = [col for row, col in highlighted_cells if row == current_row]
                
                # 找出标黄的IP字段
                highlighted_ip_fields = []
                for col in row_highlighted_cols:
                    for field_name, field_col in col_mapping.items():
                        if col == field_col and field_name in ['src_addr', 'dst_addr']:
                            highlighted_ip_fields.append(field_name)
                
                if highlighted_ip_fields:
                    # 两端标黄的特殊处理
                    if len(highlighted_ip_fields) == 2 and 'src_addr' in highlighted_ip_fields and 'dst_addr' in highlighted_ip_fields:
                        print(f"🔄 双向标黄：源地址={row_data.get('src_addr', '')}, 目的地址={row_data.get('dst_addr', '')}")
                        
                        # 为每个标黄端生成一条记录，使用本端标黄的IP进行VPC匹配
                        for ip_field in ['src_addr', 'dst_addr']:
                            # 使用本端标黄的IP匹配VPC
                            business_system, vpc_name = self.match_ip_to_vpc(row_data.get(ip_field, ''))
                            
                            # 生成规则名称
                            rule_name = self.generate_rule_name(row_data, vpc_name, len(processed_records) + 1, business_system)
                            
                            # 构建记录
                            record = self.build_record(row_data, business_system, vpc_name, rule_name)
                            
                            # 记录是哪一端标黄
                            record['highlighted_side'] = ip_field
                            
                            processed_records.append(record)
                            
                            print(f"  🟨 {ip_field}标黄: {row_data.get(ip_field, '')} -> VPC: {vpc_name}")
                        
                        print(f"🔄 双向标黄处理完成，生成 2 条记录")
                    else:
                        # 单端标黄或其他情况，为每个标黄的IP字段生成一条记录
                        for ip_field in highlighted_ip_fields:
                            # 使用标黄的IP匹配VPC
                            business_system, vpc_name = self.match_ip_to_vpc(row_data.get(ip_field, ''))
                            
                            # 生成规则名称
                            rule_name = self.generate_rule_name(row_data, vpc_name, len(processed_records) + 1, business_system)
                            
                            record = self.build_record(row_data, business_system, vpc_name, rule_name)
                            processed_records.append(record)
                            
                            print(f"  🟨 标黄{ip_field}: {row_data.get(ip_field, '')} -> VPC: {vpc_name}")
                else:
                    # 没有标黄IP，按正常方式处理
                    business_system, vpc_name = self.match_ip_to_vpc(row_data.get('src_addr', ''))
                    
                    # 如果源IP匹配失败，尝试目的IP
                    if vpc_name == '默认VPC':
                        business_system, vpc_name = self.match_ip_to_vpc(row_data.get('dst_addr', ''))
                        if vpc_name != '默认VPC':
                            print(f"  � 使用目的IP匹配: {row_data.get('dst_addr', '')} -> {vpc_name}")
                    
                    rule_name = self.generate_rule_name(row_data, vpc_name, len(processed_records) + 1, business_system)
                    record = self.build_record(row_data, business_system, vpc_name, rule_name)
                    processed_records.append(record)
            
            # 按业务系统分组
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
    
    def build_record(self, row_data: Dict, business_system: str, vpc_name: str, rule_name: str) -> Dict:
        """构建记录"""
        # 获取防火墙名称 - 根据业务系统类型决定匹配策略
        firewall_name = ''
        if '思特奇' in business_system or 'sitech' in business_system.lower():
            # 思特奇系统：优先匹配源地址，如果失败则匹配目的地址
            firewall_name = self.get_firewall_name(row_data.get('src_addr', ''))
            if not firewall_name:
                firewall_name = self.get_firewall_name(row_data.get('dst_addr', ''))
        
        # 处理端口 - 确保经过parse_port_range处理
        protocol = row_data.get('protocol', 'TCP').upper()
        raw_src_port = str(row_data.get('src_port', '1:65535'))
        raw_dst_port = str(row_data.get('dst_port', '1:65535'))
        
        # 检查端口字段中是否包含ICMP信息
        src_port_icmp = 'ICMP' in raw_src_port.upper()
        dst_port_icmp = 'ICMP' in raw_dst_port.upper()
        
        # 如果协议字段不是ICMP，但端口字段中有ICMP，则使用ICMP
        if protocol != 'ICMP' and (src_port_icmp or dst_port_icmp):
            protocol = 'ICMP'
            print(f"✅ 从端口字段检测到ICMP协议: src={raw_src_port}, dst={raw_dst_port}")
        
        # ICMP协议没有端口概念
        if protocol == 'ICMP':
            src_port = ''
            dst_port = ''
        else:
            src_port = self.parse_port_range(raw_src_port)
            dst_port = self.parse_port_range(raw_dst_port)
        
        # 设置动作 - 根据业务系统区分
        action_value = row_data.get('action', 'ALLOW')
        if '思特奇' in business_system:
            action_value = '允许'
        
        # 处理承载网映射 - 根据用户需求调整
        network_type = row_data.get('network_type', '').strip()
        src_nat = row_data.get('src_nat', '').strip()
        dst_nat = row_data.get('dst_nat', '').strip()
        
        # 如果网络类型为承载网，根据标黄情况处理对端地址
        if network_type == '承载网':
            print(f"✅ SmartProcessor检测到承载网模式: {network_type}")
            print(f"  源地址: {row_data.get('src_addr', '')}")
            print(f"  目的地址: {row_data.get('dst_addr', '')}")
            print(f"  源承载网: {src_nat}")
            print(f"  目的承载网: {dst_nat}")
            
            # 注意：在SmartProcessor中，我们无法直接检测标黄情况
            # 所以按照简化逻辑：如果有承载网地址，就替换对端地址
            if src_nat and not dst_nat:
                # 只有源承载网，替换源地址（假设源地址是对端）
                row_data['src_addr'] = src_nat
                print(f"✅ 承载网模式：使用源承载网 {src_nat} 作为源地址")
            elif dst_nat and not src_nat:
                # 只有目的承载网，替换目的地址（假设目的地址是对端）
                row_data['dst_addr'] = dst_nat
                print(f"✅ 承载网模式：使用目的承载网 {dst_nat} 作为目的地址")
            elif src_nat and dst_nat:
                # 两端都有承载网，保持原样或按需处理
                print(f"✅ 承载网模式：两端都有承载网地址，保持原地址")
            
        return {
            'name': rule_name,
            'vpc_name': vpc_name,
            'business_system': business_system,
            'description': row_data.get('remark', row_data.get('app_protocol', '')),  # 使用remark或app_protocol作为描述
            'remark': row_data.get('remark', ''),
            'src_addr': row_data.get('src_addr', ''),
            'dst_addr': row_data.get('dst_addr', ''),
            'src_port': src_port,
            'dst_port': dst_port,
            'protocol': protocol,
            'action': action_value,
            'ip_version': row_data.get('ip_version', 'V4'),
            'network_type': row_data.get('network_type', ''),
            'src_nat': row_data.get('src_nat', ''),
            'dst_nat': row_data.get('dst_nat', ''),
            'firewall_name': firewall_name,  # 添加防火墙名称
        }
    
    def write_to_template(self, records: List[Dict], template_path: str, output_dir: str):
        """写入模板文件"""
        if not records:
            print(f"⚠️ 没有记录需要写入模板: {template_path}")
            return
        
        try:
            # 创建输出目录
            os.makedirs(output_dir, exist_ok=True)
            
            # 生成带时间戳的输出文件名
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            template_name = os.path.basename(template_path)
            base_name, ext = os.path.splitext(template_name)
            output_file = os.path.join(output_dir, f"{base_name}_{timestamp}{ext}")
            
            # 处理.xlsx文件（使用openpyxl）
            import shutil
            shutil.copy2(template_path, output_file)
            
            # 打开模板文件
            wb = openpyxl.load_workbook(output_file)
            sheet = wb.active
            
            # 找到最后一行
            last_row = sheet.max_row
            
            # 根据模板名称确定字段映射
            if '思特奇' in template_name:
                # 思特奇模板字段映射
                field_mapping = {
                    'A': 'vpc_name',        # A列 - VPC名称
                    'B': 'firewall_name',   # B列 - 防火墙名称
                    'C': 'name',            # C列 - 规则名称(*)
                    'D': 'ip_version',      # D列 - IP版本(*)
                    'E': 'action',          # E列 - 动作(*)
                    'F': 'protocol',        # F列 - 协议(*)
                    'G': 'src_addr',        # G列 - 源地址(*)
                    'H': 'src_port',        # H列 - 源端口
                    'I': 'dst_addr',        # I列 - 目的地址(*)
                    'J': 'dst_port',        # J列 - 目的端口
                    'K': 'description',     # K列 - 备注
                }
            else:
                # 苏研模板字段映射
                field_mapping = {
                    'A': 'vpc_name',      # A列 - 所属VPC名称(*)
                    'B': 'name',          # B列 - 名称(*)
                    'C': 'description',    # C列 - 描述
                    'D': 'src_addr',      # D列 - 源IP(*)
                    'E': 'dst_addr',      # E列 - 目的IP(*)
                    'F': 'src_port',      # F列 - 源端口
                    'G': 'dst_port',      # G列 - 目的端口
                    'H': 'protocol',      # H列 - 协议(*)
                    'I': 'action',        # I列 - 行为(*)
                    'J': 'ip_version',    # J列 - IP类型(*)
                }
            
            # 写入记录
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
            # 如果写入失败，至少保存记录到文本文件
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
        
        # 加载VPC映射
        self.load_vpc_mapping()
        
        # 查找所有Excel文件
        excel_files = [f for f in os.listdir(policy_dir) if f.endswith(('.xlsx', '.xls'))]
        
        if not excel_files:
            print("❌ 未找到Excel文件")
            return
        
        print(f"📁 找到 {len(excel_files)} 个文件")
        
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
            
            # 根据业务系统名称选择对应的模板
            template_path = None
            if '苏研' in business_system:
                template_path = templates.get('苏研')
            elif '思特奇' in business_system:
                template_path = templates.get('思特奇')
            
            if template_path:
                full_template_path = os.path.join(self.project_root, template_path)
                if os.path.exists(full_template_path):
                    print(f"📝 为业务系统 '{business_system}' 生成模板: {template_path}")
                    self.write_to_template(records, full_template_path, output_dir)
                else:
                    print(f"⚠️ 模板文件不存在: {full_template_path}")
            else:
                print(f"⚠️ 未找到业务系统 '{business_system}' 对应的模板")
        
        print(f"\n🎉 处理完成！结果保存在 '{output_dir}' 目录")

if __name__ == "__main__":
    processor = SmartPolicyProcessor()
    processor.process_all_files("策略单")
