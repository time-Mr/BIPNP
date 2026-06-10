#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import logging
import yaml
import openpyxl
from version import get_version
from path_utils import get_project_root, get_resource_path, get_templates_path, get_conf_path, get_output_path, get_vpc_mapping_path, get_icon_path
from openpyxl.styles.proxy import StyleProxy
from typing import Dict, List, Tuple, Optional
import ipaddress
import re
from collections import defaultdict
import threading
import shutil
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

# No longer need XLS support since both templates are now XLSX

# 智能表头检测器已集成到SmartPolicyProcessor中
# from smart_header_detector import SmartHeaderDetector
from smart_policy_processor import SmartPolicyProcessor

# 设置日志
logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(message)s', datefmt='%H:%M:%S')
logger = logging.getLogger(__name__)

class PolicyProcessor:
    """策略单处理器（兼容旧版本）"""
    
    def __init__(self, gui_callback=None, config=None):
        # 获取项目根目录
        self.project_root = get_project_root()
        self.gui_callback = gui_callback
        self.config = config or self.load_default_config()
        self.vpc_data = {}
        self.current_workbook = None
        # 初始化智能处理器
        from smart_policy_processor import SmartPolicyProcessor
        self.smart_processor = SmartPolicyProcessor()
        
        # 初始化时加载VPC映射数据（延迟到GUI初始化后）
        self._vpc_mapping_loaded = False
        
        # 初始化计数器
        self.sitech_global_counter = 0
        self.vpc_counters = {}
        
    def log_message(self, message):
        """统一的日志输出"""
        logger.info(message)
        if self.gui_callback:
            self.gui_callback(message)
    
    def _parse_ip_range(self, range_str: str) -> List[str]:
        """解析IP范围字符串为IP地址列表
        
        Args:
            range_str: IP范围字符串，支持格式：
                      - 10.252.241.20-29
                      - 10.252.241.20-10.252.241.29
        
        Returns:
            IP地址列表
        """
        try:
            import ipaddress
            
            # 移除空格
            range_str = range_str.strip()
            
            # 分割范围
            parts = range_str.split('-')
            if len(parts) != 2:
                self.log_message(f"⚠️ 无效的IP范围格式: {range_str}")
                return []
            
            start_part = parts[0].strip()
            end_part = parts[1].strip()
            
            # 处理简写格式：10.252.241.20-29
            if '.' in end_part and '.' in start_part:
                # 完整格式：10.252.241.20-10.252.241.29
                start_ip = ipaddress.IPv4Address(start_part)
                end_ip = ipaddress.IPv4Address(end_part)
            else:
                # 简写格式：10.252.241.20-29
                start_ip = ipaddress.IPv4Address(start_part)
                start_parts = str(start_ip).split('.')
                end_parts = end_part.split('.')
                
                # 构建完整结束IP
                if len(end_parts) == 1:
                    # 只有最后一个数字不同：10.252.241.20-29
                    end_ip_str = f"{start_parts[0]}.{start_parts[1]}.{start_parts[2]}.{end_parts[0]}"
                    end_ip = ipaddress.IPv4Address(end_ip_str)
                else:
                    self.log_message(f"⚠️ 不支持的IP范围格式: {range_str}")
                    return []
            
            # 生成IP范围
            if start_ip > end_ip:
                self.log_message(f"⚠️ IP范围起始地址大于结束地址: {range_str}")
                return []
            
            # 限制范围大小，避免生成过多IP
            range_size = int(end_ip) - int(start_ip) + 1
            if range_size > 1000:
                self.log_message(f"⚠️ IP范围过大({range_size}个IP)，已限制为1000个: {range_str}")
                range_size = 1000
            
            ips = []
            for i in range(range_size):
                ips.append(str(start_ip + i))
            
            self.log_message(f"✅ 解析IP范围 {range_str} -> {len(ips)}个IP")
            return ips
            
        except Exception as e:
            self.log_message(f"❌ IP范围解析失败: {range_str}, 错误: {e}")
            return []
    
    def _is_valid_ip(self, ip_str: str) -> bool:
        """验证IP地址格式是否有效"""
        try:
            import ipaddress
            # 支持单个IP和CIDR格式
            if '/' in ip_str:
                ipaddress.IPv4Network(ip_str, strict=False)
            else:
                ipaddress.IPv4Address(ip_str)
            return True
        except (ValueError, ipaddress.AddressValueError):
            return False
    
    def normalize_and_merge_ips(self, ip_str: str) -> str:
        """标准化IP地址并进行子网合并
        
        Args:
            ip_str: 原始IP地址字符串，可能包含多种分隔符和中文注释
            
        Returns:
            标准化后的IP地址字符串，以英文逗号分隔
        """
        if not ip_str:
            return ""
        
        try:
            # 1. 标准化分隔符，统一使用英文逗号
            ip_str = str(ip_str).replace('\n', ',').replace('、', ',').replace('，', ',').replace(';', ',').replace(' ', ',')
            
            # 2. 分割并清理IP地址
            ip_parts = [part.strip() for part in ip_str.split(',') if part.strip()]
            
            if not ip_parts:
                return ""
            
            # 3. 验证并收集有效IP地址
            valid_ips = []
            
            for part in ip_parts:
                # 去除中文注释和括号内容
                clean_part = part
                # 移除括号中的中文注释
                import re
                clean_part = re.sub(r'[（(][^）)]*[）)]', '', clean_part)
                clean_part = re.sub(r'[\u4e00-\u9fff]', '', clean_part)  # 移除中文字符
                clean_part = clean_part.strip()
                
                if not clean_part:
                    continue
                
                # 检查是否为IP范围格式（如10.252.241.20-29或10.252.241.20-10.252.241.29）
                if '-' in clean_part and not '/' in clean_part:
                    range_ips = self._parse_ip_range(clean_part)
                    valid_ips.extend(range_ips)
                elif self._is_valid_ip(clean_part):
                    valid_ips.append(clean_part)
                else:
                    # 如果不是有效IP，可能是包含其他字符，尝试提取IP
                    ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?)', clean_part)
                    if ip_match:
                        valid_ips.append(ip_match.group(1))
            
            # 4. IP子网合并
            merged_ips = self._merge_ips_to_networks(valid_ips)
            
            # 5. 最终去重并保持顺序
            final_ips = list(dict.fromkeys(merged_ips))
            
            # 6. 返回合并后的IP字符串
            return ','.join(final_ips)
            
        except Exception as e:
            self.log_message(f"❌ IP地址标准化失败: {e}, 原始值: {ip_str}")
            return ip_str  # 如果处理失败，返回原始值
    
    def _merge_ips_to_networks(self, ip_list: List[str]) -> List[str]:
        """将IP地址列表合并为最优的子网（使用75%覆盖阈值避免重叠）"""
        from data_utils import merge_ips_to_networks
        return merge_ips_to_networks(ip_list, coverage_threshold=0.75)
    
    def _find_best_network(self, start_int: int, end_int: int) -> Optional[str]:
        """找到包含指定IP范围的最佳子网
        
        Args:
            start_int: 起始IP的整数表示
            end_int: 结束IP的整数表示
            
        Returns:
            最佳子网字符串，如果无法找到合适的子网则返回None
        """
        try:
            start_ip = ipaddress.IPv4Address(start_int)
            end_ip = ipaddress.IPv4Address(end_int)
            
            # 计算IP范围大小
            range_size = end_int - start_int + 1
            
            # 如果只有一个IP，返回单个IP
            if range_size == 1:
                return str(start_ip)
            
            # 只尝试能够完美匹配的子网，避免过度覆盖
            best_network = None
            
            # 优先尝试完美匹配的子网（网络大小接近范围大小）
            for prefix_len in [32, 31, 30, 29, 28, 27, 26, 25, 24]:
                try:
                    # 创建候选网络
                    network = ipaddress.IPv4Network(f"{start_ip}/{prefix_len}", strict=False)
                    
                    # 检查网络是否包含整个范围
                    if (network.network_address <= start_ip <= network.broadcast_address and
                        network.network_address <= end_ip <= network.broadcast_address):
                        
                        # 检查网络大小是否合理（网络大小不超过范围大小的3倍）
                        network_size = network.num_addresses
                        if network_size <= range_size * 3:
                            best_network = str(network)
                            break  # 找到合适的小网络就停止
                            
                except (ipaddress.NetmaskValueError, ipaddress.AddressValueError):
                    continue
            
            return best_network
                
        except Exception:
            return None
    
    def load_default_config(self):
        """加载默认配置"""
        return {
            'extraction': {
                'highlight_color': 'FFFFFF00',
                'mode': 'highlight_only'
            },
            'highlight_columns': {
                'src_addr': ["源地址（内网）", "源地址", "源IP", "本端地址", "本地地址", "源IP地址", "源地址IP"],
                'src_nat': ["源地址对应的映射IP（承载网）", "源地址对应的映射IP", "源地址承载网", "源映射地址", "源NAT地址", "源映射", "源转换", "源公网地址", "源外网地址"],
                'src_port': ["源端口", "本地端口", "源端口号"],
                'src_port_from': ["从"],
                'dst_addr': ["目的地址（内网）", "目的地址", "目的IP", "对端地址", "远程地址", "目标地址", "目标IP", "目的IP地址"],
                'dst_nat': ["目的地址对应的映射IP（承载网）", "目的地址对应的映射IP", "目的地址承载网", "目的映射地址", "目的NAT地址", "目的映射", "目的转换", "目的公网地址", "目的外网地址"],
                'dst_port': ["目的端口", "对端端口", "远程端口", "目标端口", "目的端口号"],
                'dst_port_from': ["到"],
                'protocol': ["协议", "传输协议", "网络协议", "传输层协议"],
                'network_type': ["网络类型", "网络类型(内网/承载网)", "内网/承载网", "网络归属", "网络", "类型"],
                'remark': ["备注", "描述", "说明", "备注信息", "注释", "策略用途"]
            },
            'templates': {
                '苏研': "templates/苏研模板.xlsx",
                '思特奇': "templates/思特奇模板.xlsx"
            },
            'processing_options': {
                'min_header_matches': 2,
                'skip_no_highlight': True,
                'validate_ip_format': True
            }
        }
    
    def detect_highlighted_cells(self, sheet) -> List[Tuple[int, int]]:
        """返回所有标黄单元格的坐标列表 (row, col)"""
        highlight_color = self.config['extraction']['highlight_color'].upper()
        highlighted = []
        
        # 支持多种常见的黄色RGB值
        yellow_colors = [
            "FFFFFF00",  # 标准黄色
            "FFFF00",    # 简化黄色
            "FFFFFF99",  # 浅黄色
            "FFFFCC00",  # 深黄色
        ]
        
        self.log_message(f"正在检测标黄单元格，目标颜色: {highlight_color}")
        
        for row_idx, row in enumerate(sheet.iter_rows(), 1):
            for col_idx, cell in enumerate(row, 1):
                try:
                    # 直接检查单元格的填充属性
                    if hasattr(cell, 'fill') and cell.fill:
                        fill = cell.fill
                        
                        # 检查填充的颜色属性
                        if hasattr(fill, 'start_color') and fill.start_color:
                            start_color = fill.start_color
                            
                            # 检查RGB颜色
                            if hasattr(start_color, 'rgb') and start_color.rgb:
                                rgb_color = start_color.rgb
                                
                                if rgb_color and isinstance(rgb_color, str):
                                    # 去掉可能的FF前缀
                                    clean_rgb = rgb_color.upper()
                                    if clean_rgb.startswith('FF'):
                                        clean_rgb = clean_rgb[2:]
                                    
                                    # 检查是否为黄色
                                    if clean_rgb in yellow_colors or clean_rgb == highlight_color:
                                        self.log_message(f"发现标黄单元格: 行{row_idx}, 列{col_idx}, RGB={clean_rgb}")
                                        highlighted.append((row_idx, col_idx))
                        
                        # 检查前景色
                        elif hasattr(fill, 'fgColor') and fill.fgColor:
                            fg_color = fill.fgColor
                            if hasattr(fg_color, 'rgb') and fg_color.rgb:
                                rgb_color = fg_color.rgb
                                if rgb_color and isinstance(rgb_color, str):
                                    clean_rgb = rgb_color.upper()
                                    if clean_rgb.startswith('FF'):
                                        clean_rgb = clean_rgb[2:]
                                    
                                    if clean_rgb in yellow_colors or clean_rgb == highlight_color:
                                        self.log_message(f"发现标黄单元格(前景): 行{row_idx}, 列{col_idx}, RGB={clean_rgb}")
                                        highlighted.append((row_idx, col_idx))
                        
                        # 检查主题颜色
                        elif hasattr(fill, 'start_color') and fill.start_color:
                            start_color = fill.start_color
                            if hasattr(start_color, 'theme') and start_color.theme is not None:
                                # 某些主题颜色可能是黄色
                                if start_color.theme in [3, 4, 5, 6, 7, 8]:  # 常见的黄色主题索引
                                    self.log_message(f"发现标黄单元格(主题): 行{row_idx}, 列{col_idx}, 主题={start_color.theme}")
                                    highlighted.append((row_idx, col_idx))
                        
                        # 检查索引颜色
                        elif hasattr(fill, 'start_color') and fill.start_color:
                            start_color = fill.start_color
                            if hasattr(start_color, 'indexed') and start_color.indexed is not None:
                                if start_color.indexed in [6, 27, 43, 44]:  # 常见的黄色索引
                                    self.log_message(f"发现标黄单元格(索引): 行{row_idx}, 列{col_idx}, 索引={start_color.indexed}")
                                    highlighted.append((row_idx, col_idx))
                
                except Exception as e:
                    self.log_message(f"检查单元格({row_idx}, {col_idx})时出错: {e}")
                    continue
        
        self.log_message(f"共找到 {len(highlighted)} 个标黄单元格")
        return highlighted
    
    def locate_header_row(self, sheet, min_row: int) -> Tuple[Optional[int], Dict[str, int], Dict[str, str]]:
        """使用智能表头检测器检测表头行"""
        self.log_message("🔍 使用智能表头检测器进行表头检测...")
        
        # 使用SmartPolicyProcessor的表头检测功能
        smart_processor = SmartPolicyProcessor()
        header_row, field_mapping = smart_processor.detect_header_row(sheet)
        
        if header_row == 0:
            self.log_message("❌ 智能表头检测失败，未找到合适的表头行")
            return None, {}, {}
        
        self.log_message(f"✅ 智能表头检测成功: 第{header_row}行")
        self.log_message(f"📋 字段映射: {field_mapping}")
        
        # 将字段映射转换为列索引（保持与原GUI兼容）
        column_indices = {}
        for field_name, col_index in field_mapping.items():
            column_indices[field_name] = col_index
        
        return header_row, column_indices, {}   
    
    def _ensure_vpc_data_loaded_for_file_processing(self):
        """确保文件处理时VPC数据已加载"""
        try:
            self.log_message("🔍 开始检查VPC数据加载状态...")
            
            # 检查并加载VPC映射数据
            vpc_mapping_file = self.config.get('vpc_mapping', {}).get('file')
            self.log_message(f"🔍 VPC映射文件路径: {vpc_mapping_file}")
            
            if vpc_mapping_file and os.path.exists(vpc_mapping_file):
                self.log_message(f"✅ VPC映射文件存在: {vpc_mapping_file}")
                
                # 检查处理器状态
                self.log_message(f"🔍 处理器状态检查: hasattr(self, 'processor') = {hasattr(self, 'processor')}")
                
                # 如果处理器不存在，创建一个临时处理器
                if not hasattr(self, 'processor') or not self.processor:
                    self.log_message("🔄 创建临时处理器用于VPC匹配...")
                    # 直接使用当前文件中定义的PolicyProcessor类
                    self.processor = PolicyProcessor(gui_callback=self.log_message)
                    self.processor.config = self.config
                
                self.log_message(f"🔍 主处理器存在: {self.processor is not None}")
                self.log_message(f"🔍 智能处理器存在: {hasattr(self.processor, 'smart_processor') and self.processor.smart_processor is not None}")
                
                # 确保智能处理器VPC数据已加载
                if hasattr(self.processor, 'smart_processor') and self.processor.smart_processor:
                    smart_processor = self.processor.smart_processor
                    self.log_message(f"🔍 智能处理器VPC数据状态: hasattr(smart_processor, 'vpc_data') = {hasattr(smart_processor, 'vpc_data')}")
                    if hasattr(smart_processor, 'vpc_data'):
                        vpc_data_size = len(smart_processor.vpc_data) if smart_processor.vpc_data else 0
                        self.log_message(f"🔍 智能处理器VPC数据大小: {vpc_data_size}")
                    
                    if not hasattr(smart_processor, 'vpc_data') or not smart_processor.vpc_data:
                        self.log_message("🔄 加载智能处理器VPC映射...")
                        smart_processor.load_vpc_mapping(vpc_mapping_file)
                        self.log_message(f"✅ 文件处理阶段加载智能处理器VPC映射: {vpc_mapping_file}")
                
                # 确保主处理器VPC数据已加载
                self.log_message(f"🔍 主处理器VPC数据状态: hasattr(self.processor, 'vpc_data') = {hasattr(self.processor, 'vpc_data')}")
                if hasattr(self.processor, 'vpc_data'):
                    vpc_data_size = len(self.processor.vpc_data) if self.processor.vpc_data else 0
                    self.log_message(f"🔍 主处理器VPC数据大小: {vpc_data_size}")
                
                if not hasattr(self.processor, 'vpc_data') or not self.processor.vpc_data:
                    self.log_message("🔄 加载主处理器VPC映射...")
                    self.log_message(f"🔍 调用load_vpc_mapping方法: {vpc_mapping_file}")
                    
                    # 检查文件是否存在和可读
                    if os.path.exists(vpc_mapping_file):
                        self.log_message(f"✅ VPC映射文件存在: {vpc_mapping_file}")
                        file_size = os.path.getsize(vpc_mapping_file)
                        self.log_message(f"🔍 文件大小: {file_size} 字节")
                    else:
                        self.log_message(f"❌ VPC映射文件不存在: {vpc_mapping_file}")
                    
                    # 调用加载方法
                    self.processor.vpc_data = self.processor.load_vpc_mapping(vpc_mapping_file)
                    self.processor._vpc_mapping_loaded = True
                    self.log_message(f"✅ 文件处理阶段加载主处理器VPC映射: {vpc_mapping_file}")
                    
                    # 显示加载后的数据统计
                    if self.processor.vpc_data:
                        total_subnets = sum(len(subnet_map) for subnet_map in self.processor.vpc_data.values())
                        self.log_message(f"📊 主处理器VPC数据统计: 工作表数={len(self.processor.vpc_data)}, 总子网数={total_subnets}")
                        
                        # 详细显示每个工作表的数据
                        for sheet_name, subnet_map in self.processor.vpc_data.items():
                            self.log_message(f"  工作表 '{sheet_name}': {len(subnet_map)} 条子网")
                            if subnet_map:
                                # 显示前3个子网作为示例
                                for i, (subnet, vpc) in enumerate(list(subnet_map.items())[:3]):
                                    self.log_message(f"    子网{i+1}: {subnet} -> {vpc}")
                            else:
                                self.log_message(f"    ⚠️ 工作表 '{sheet_name}' 没有子网数据")
                    else:
                        self.log_message("❌ VPC数据加载失败，数据为空")
            else:
                self.log_message("⚠️ VPC映射文件未找到或未配置")
                
        except Exception as e:
            self.log_message(f"❌ 文件处理阶段加载VPC数据时出错: {e}")
            import traceback
            traceback.print_exc()
    
    def process_file(self, file_path: str) -> Dict[str, List[Dict]]:
        """处理单个Excel文件"""
        self.log_message(f"开始处理文件: {os.path.basename(file_path)}")
        
        try:
            # 确保VPC映射数据已加载
            self._ensure_vpc_data_loaded_for_file_processing()
            
            # 先用data_only=False加载以获取格式信息
            wb = openpyxl.load_workbook(file_path, data_only=False)
            sheet = wb.worksheets[0]
            
            # 存储工作簿对象以便解析样式
            self.current_workbook = wb
            self.current_sheet = sheet
            
            # 检测标黄单元格
            highlighted = self.detect_highlighted_cells(sheet)
            highlighted_rows = sorted(set(row for row, _ in highlighted)) if highlighted else []
            self.log_message(f"发现标黄行: {highlighted_rows}")
            
            # 定位表头
            header_result = self.locate_header_row(sheet, highlighted_rows if highlighted_rows else [3])
            if len(header_result) == 3:
                header_row, col_indices, _ = header_result
            elif len(header_result) == 2:
                header_row, col_indices = header_result
            else:
                self.log_message(f"❌ 表头检测返回值格式错误: {header_result}")
                wb.close()
                return {}
                
            if header_row is None:
                self.log_message(f"文件 {file_path} 表头定位失败，跳过")
                wb.close()
                return {}
            
            self.log_message(f"表头行确定为第 {header_row} 行")
            
            # 处理合并单元格 - 在检测标黄之前处理
            self.process_merged_cells(sheet)
            
            # 重新检测标黄单元格（合并单元格处理后）
            highlighted = self.detect_highlighted_cells(sheet)
            highlighted_rows = sorted(set(row for row, _ in highlighted)) if highlighted else []
            self.log_message(f"合并单元格处理后，发现标黄行: {highlighted_rows}")
            
            # 解析标黄行数据
            records = []
            for row in highlighted_rows:
                # 跳过表头行，但不跳过数据行
                if row == header_row:  # 只跳过表头行
                    self.log_message(f"⚠️ 跳过表头行: 第{row}行")
                    continue
                
                # 检查该行中哪些IP地址列被标黄
                highlighted_ip_cols = []
                for (highlighted_row, highlighted_col) in highlighted:
                    if highlighted_row == row:
                        # 检查这个标黄的列是否是IP地址相关列
                        matched = False
                        for field_name, col_idx in col_indices.items():
                            if col_idx == highlighted_col and field_name in ['src_addr', 'dst_addr', 'src_nat', 'dst_nat']:
                                highlighted_ip_cols.append(field_name)
                                matched = True
                                break
                        # 如果标黄列不在映射中但包含IP数据，自动检测并添加
                        if not matched:
                            cell_val = sheet.cell(row=row, column=highlighted_col).value
                            if cell_val and isinstance(cell_val, str):
                                import ipaddress
                                cleaned = str(cell_val).strip().replace('\n', ',').split(',')[0].strip()
                                try:
                                    ipaddress.IPv4Address(cleaned.split('/')[0])
                                    self.log_message(f"🔍 行{row}标黄列{highlighted_col}含IP数据但未映射，自动识别")
                                    # 判断是src侧还是dst侧
                                    if 'src_addr' in col_indices and highlighted_col > col_indices['src_addr']:
                                        field_name = 'src_nat'
                                        col_indices['src_nat'] = highlighted_col
                                    elif 'dst_addr' in col_indices and highlighted_col > col_indices['dst_addr']:
                                        field_name = 'dst_nat'
                                        col_indices['dst_nat'] = highlighted_col
                                    else:
                                        field_name = 'src_addr'
                                        col_indices['src_addr'] = highlighted_col
                                    highlighted_ip_cols.append(field_name)
                                    self.log_message(f"✅ 自动添加字段映射: {field_name}=列{highlighted_col}")
                                except:
                                    pass
                
                self.log_message(f"🔍 行{row}标黄的IP列: {highlighted_ip_cols}")
                
                if not highlighted_ip_cols:
                    # 如果没有IP地址列标黄，按原来的方式处理
                    record = self.parse_row_data(sheet, row, col_indices)
                    if record:
                        records.append(record)
                        
                        # 检查是否需要生成ICMP记录
                        if record.get('needs_icmp', False):
                            icmp_record = self.generate_icmp_record(record)
                            if icmp_record:
                                records.append(icmp_record)
                                self.log_message(f"✅ 生成ICMP记录: {icmp_record.get('src_addr')} -> {icmp_record.get('dst_addr')}")
                                
                                # 清理原记录中的ICMP端口
                                original_dst_port = record.get('dst_port', '')
                                if original_dst_port:
                                    cleaned_dst_port = self.clean_icmp_from_ports(original_dst_port)
                                    record['dst_port'] = cleaned_dst_port
                                    self.log_message(f"✅ 清理原记录ICMP端口: {original_dst_port} -> {cleaned_dst_port}")
                                
                                # 移除ICMP标记
                                record['needs_icmp'] = False
                elif len(highlighted_ip_cols) == 1:
                    # 如果只有一个IP地址列标黄，为该列生成一条记录
                    record = self.parse_row_data(sheet, row, col_indices, primary_ip_field=highlighted_ip_cols[0])
                    if record:
                        records.append(record)
                        
                        # 检查是否需要生成ICMP记录
                        if record.get('needs_icmp', False):
                            icmp_record = self.generate_icmp_record(record)
                            if icmp_record:
                                records.append(icmp_record)
                                self.log_message(f"✅ 生成ICMP记录: {icmp_record.get('src_addr')} -> {icmp_record.get('dst_addr')}")
                                
                                # 清理原记录中的ICMP端口
                                original_dst_port = record.get('dst_port', '')
                                if original_dst_port:
                                    cleaned_dst_port = self.clean_icmp_from_ports(original_dst_port)
                                    record['dst_port'] = cleaned_dst_port
                                    self.log_message(f"✅ 清理原记录ICMP端口: {original_dst_port} -> {cleaned_dst_port}")
                                
                                # 移除ICMP标记
                                record['needs_icmp'] = False
                else:
                    # 如果多个IP地址列标黄（双向标黄），需要生成多条VPC名称不同的记录
                    self.log_message(f"🔄 行{row}发现双向标黄: {highlighted_ip_cols}，生成多条VPC名称不同的记录")
                    
                    # 首先解析一次基础数据（不进行VPC匹配）
                    base_record = {}
                    self.log_message(f"🔍 开始读取第{row}行数据，col_indices: {col_indices}")
                    for field_name, col_idx in col_indices.items():
                        cell_value = sheet.cell(row=row, column=col_idx).value
                        self.log_message(f"🔍 {field_name}: 列{col_idx} -> {cell_value}")
                        if cell_value is not None:
                            # Clean special characters from cell value
                            cleaned_value = str(cell_value).replace('\n', ',').replace('\r', '').replace('\t', ' ').strip()
                            base_record[field_name] = cleaned_value
                            self.log_message(f"DEBUG: Cleaned {field_name}: {repr(cell_value)} -> {repr(cleaned_value)}")
                            self.log_message(f"✅ {field_name} 设置为: {base_record[field_name]}")
                        else:
                            self.log_message(f"❌ {field_name} 是 None")
                    
                    # 手动读取承载网数据（如果字段映射中没有）
                    # nat列是地址列的后一列
                    if 'src_nat' not in base_record and 'src_addr' in col_indices:
                        src_nat_col = col_indices['src_addr'] + 1
                        src_nat_value = sheet.cell(row=row, column=src_nat_col).value
                        if src_nat_value:
                            base_record['src_nat'] = str(src_nat_value).strip()
                            self.log_message(f"✅ 手动读取 src_nat: {base_record['src_nat']}")
                    
                    if 'dst_nat' not in base_record and 'dst_addr' in col_indices:
                        dst_nat_col = col_indices['dst_addr'] + 1
                        dst_nat_value = sheet.cell(row=row, column=dst_nat_col).value
                        if dst_nat_value:
                            base_record['dst_nat'] = str(dst_nat_value).strip()
                            self.log_message(f"✅ 手动读取 dst_nat: {base_record['dst_nat']}")
                    
                    self.log_message(f"🔍 base_record: {base_record}")
                    
                    # 清洗地址/nat字段中的中文文本（端口字段不参与）
                    import re
                    for field in ['src_addr', 'dst_addr', 'src_nat', 'dst_nat']:
                        val = base_record.get(field, '')
                        if val and re.search(r'[\u4e00-\u9fff]|\(VIP\)|（VIP）|、|IP[：:]|域[：: ]', str(val)):
                            cleaned = str(val).replace('\n', ',').replace('\r', '').replace(';', ',').replace('、', ',').replace('，', ',')
                            cleaned = re.sub(r'[\u4e00-\u9fff（）()：:【】\s]+|\(VIP\)|（VIP）|VIP|IP[：:]|网段[：:]|[A-Z]域[：: ]*', '', cleaned)
                            if re.search(r'[A-Za-z]', cleaned):
                                ip_matches = re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?', cleaned)
                                if ip_matches:
                                    cleaned = ','.join(ip_matches)
                            cleaned = cleaned.strip(',;，；、\n ')
                            if cleaned:
                                self.log_message(f"🧹 清洗 {field}: '{val}' -> '{cleaned}'")
                                base_record[field] = cleaned
                    
                    # 为双向标黄的情况生成两条记录，每端标黄生成一条记录
                    if 'src_addr' in highlighted_ip_cols and 'dst_addr' in highlighted_ip_cols:
                        self.log_message(f"🔄 双向标黄：源地址={base_record.get('src_addr')}, 目的地址={base_record.get('dst_addr')}")
                        
                        # 设置当前处理的行和列索引，供承载网处理使用
                        self.current_processing_row = row
                        self.current_col_indices = col_indices
                        
                        # 首先处理端口合并（从xx到xx格式）
                        self.merge_port_ranges(sheet, row, base_record, col_indices)
                        
                        # 为双向标黄生成两条记录，每端一条记录
                        for ip_field in ['src_addr', 'dst_addr']:
                            ip_str = base_record.get(ip_field, '')
                            
                            self.log_message(f"🔍 {ip_field}标黄IP: {ip_str}")
                            
                            # 为每个标黄端生成一条记录
                            record = base_record.copy()
                            
                            # 匹配IP到VPC
                            business_system, vpc_name = self.match_ip_to_vpc(ip_str)
                            
                            self.log_message(f"   -> 业务系统: {business_system}, VPC: {vpc_name}")
                            self.log_message(f"   -> IP地址: {ip_str}")
                            
                            record['business_system'] = business_system
                            record['vpc_name'] = vpc_name
                            record['highlighted_side'] = ip_field
                            record[ip_field] = ip_str  # 保持原始IP字符串
                            
                            # 获取防火墙名称
                            firewall_name = self.get_firewall_name_for_record(record, ip_field)
                            record['firewall_name'] = firewall_name
                            
                            # 不在这里设置规则名称，在最后统一设置
                            record['name'] = ''
                            
                            # 处理承载网映射
                            record = self.process_carrier_network_mapping(record)
                            
                            # 设置默认值（协议、端口、动作、IP版本等）
                            record = self.set_default_values(record)
                            
                            # 处理ICMP拆分
                            split_records = self.split_icmp_ports(record)
                            if len(split_records) > 1:
                                for i, split_record in enumerate(split_records):
                                    split_record = self.set_default_values(split_record)
                                    split_record['business_system'] = business_system
                                    split_record['vpc_name'] = vpc_name
                                    split_record['firewall_name'] = firewall_name
                                    split_record['highlighted_side'] = ip_field
                                    records.append(split_record)
                            else:
                                records.append(record)
                            
                            self.log_message(f"  🟨 {ip_field}标黄: {ip_str} -> VPC: {vpc_name}")
                        
                        self.log_message(f"🔄 双向标黄处理完成，生成 {len(records)} 条记录")
                    else:
                        # 其他多IP标黄情况，按原逻辑处理
                        # 首先解析基础数据
                        base_record = {}
                        self.log_message(f"🔍 开始读取第{row}行数据（单列标黄），col_indices: {col_indices}")
                        for field_name, col_idx in col_indices.items():
                            cell_value = sheet.cell(row=row, column=col_idx).value
                            self.log_message(f"🔍 {field_name}: 列{col_idx} -> {cell_value}")
                            if cell_value is not None:
                                base_record[field_name] = str(cell_value).strip()
                                self.log_message(f"✅ {field_name} 设置为: {base_record[field_name]}")
                            else:
                                self.log_message(f"❌ {field_name} 是 None")
                        
                        self.log_message(f"🔍 base_record: {base_record}")
                        
                        for ip_field in highlighted_ip_cols:
                            ip_str = base_record.get(ip_field, '')
                            
                            # 按VPC分组IP地址
                            vpc_groups = self.group_ips_by_vpc(ip_str, ip_field)
                            
                            self.log_message(f"🔍 {ip_field}标黄IP: {ip_str}")
                            
                            if not vpc_groups:
                                # 没有IP或无法分组，使用原来的逻辑
                                record = base_record.copy()
                                
                                # 对当前标黄的IP字段进行VPC匹配
                                if ip_field in record and record[ip_field]:
                                    biz_system, vpc_name = self.find_business_system(record, primary_ip_field=ip_field)
                                    record['business_system'] = biz_system
                                    record['vpc_name'] = vpc_name or '默认VPC'
                                else:
                                    record['business_system'] = '默认业务系统'
                                    record['vpc_name'] = '默认VPC'
                                
                                self.log_message(f"   -> 业务系统: {record['business_system']}, VPC: {record['vpc_name']}")
                                
                                # 获取防火墙名称
                                firewall_name = self.get_firewall_name_for_record(record)
                                record['firewall_name'] = firewall_name
                                
                                # 不在这里设置规则名称，在最后统一设置
                                record['name'] = ''
                                
                                # 处理承载网映射
                                record = self.process_carrier_network_mapping(record)
                                
                                # 处理其他字段（端口、协议等）
                                record = self.set_default_values(record)
                                
                                # 处理ICMP拆分
                                split_records = self.split_icmp_ports(record)
                                if len(split_records) > 1:
                                    for i, split_record in enumerate(split_records):
                                        split_record = self.set_default_values(split_record)
                                        # 保持相同的业务系统和VPC信息
                                        split_record['business_system'] = record['business_system']
                                        split_record['vpc_name'] = record['vpc_name']
                                        split_record['firewall_name'] = record.get('firewall_name', '')
                                        if i == 0:
                                            records.append(split_record)
                                        else:
                                            self.additional_records.append(split_record)
                                else:
                                    records.append(record)
                            else:
                                # 按VPC分组处理
                                for vpc_key, vpc_data in vpc_groups.items():
                                    record = base_record.copy()
                                    
                                    business_system = vpc_data['business_system']
                                    vpc_name = vpc_data['vpc_name']
                                    grouped_ips = vpc_data['ips']
                                    
                                    self.log_message(f"   -> VPC分组: {vpc_name} (业务系统: {business_system})")
                                    self.log_message(f"   -> IP地址: {grouped_ips}")
                                    
                                    record['business_system'] = business_system
                                    record['vpc_name'] = vpc_name
                                    record[ip_field] = grouped_ips  # 使用分组后的IP字符串
                                    
                                    # 获取防火墙名称
                                    firewall_name = self.get_firewall_name_for_record(record)
                                    record['firewall_name'] = firewall_name
                                    
                                    # 不在这里设置规则名称，在最后统一设置
                                    record['name'] = ''
                                    
                                    # 处理承载网映射
                                    record = self.process_carrier_network_mapping(record)
                                    
                                    # 处理其他字段（端口、协议等）
                                    record = self.set_default_values(record)
                                    
                                    # 处理ICMP拆分
                                    split_records = self.split_icmp_ports(record)
                                    if len(split_records) > 1:
                                        for i, split_record in enumerate(split_records):
                                            split_record = self.set_default_values(split_record)
                                            # 保持相同的业务系统和VPC信息
                                            split_record['business_system'] = business_system
                                            split_record['vpc_name'] = vpc_name
                                            split_record['firewall_name'] = firewall_name
                                            if i == 0:
                                                records.append(split_record)
                                            else:
                                                self.additional_records.append(split_record)
                                    else:
                                        records.append(record)
                    
                    self.log_message(f"🔄 单列标黄处理完成，生成 {len(records)} 条记录")
            
            wb.close()
            
            # 添加额外的记录（ICMP拆分产生的）
            if hasattr(self, 'additional_records') and self.additional_records:
                records.extend(self.additional_records)
                self.log_message(f"🔄 添加了 {len(self.additional_records)} 条额外记录（ICMP拆分）")
                self.additional_records.clear()  # 清空额外记录
            
            # 统一生成规则名称（总是生成策略名称）
            if records:
                self.generate_rule_names_for_records(records)
            
            # 按业务系统分组
            result = {}
            for record in records:
                biz_system = record.get('business_system', '未知业务系统')
                if biz_system not in result:
                    result[biz_system] = []
                result[biz_system].append(record)
            
            self.log_message(f"文件 {file_path} 处理完成，生成 {len(records)} 条记录")
            return result
            
        except Exception as e:
            self.log_message(f"处理文件 {file_path} 时出错: {e}")
            import traceback
            traceback.print_exc()
            return {}
    
    def merge_port_ranges(self, sheet, row: int, record: Dict, col_indices: Dict):
        """合并端口范围（从xx到xx格式）"""
        # 检查是否是分开的端口格式（从xx到xx）
        # 使用实际的字段映射来检测端口格式
        src_port_from_col = None
        src_port_to_col = None
        dst_port_from_col = None
        dst_port_to_col = None
        
        # 检查源端口字段是否包含"从"和"到"
        if 'src_port' in col_indices:
            src_port_col = col_indices['src_port']
            for check_col in range(max(1, src_port_col - 2), min(src_port_col + 3, sheet.max_column + 1)):
                header_value = sheet.cell(row=1, column=check_col).value
                header_value2 = sheet.cell(row=2, column=check_col).value
                if header_value:
                    header_str = str(header_value).strip()
                    if header_str == "从":
                        src_port_from_col = check_col
                    elif header_str == "到":
                        src_port_to_col = check_col
                if header_value2:
                    header_str2 = str(header_value2).strip()
                    if header_str2 == "从":
                        src_port_from_col = check_col
                    elif header_str2 == "到":
                        src_port_to_col = check_col
        
        # 检查目的端口字段是否包含"从"和"到"
        if 'dst_port' in col_indices:
            dst_port_col = col_indices['dst_port']
            for check_col in range(max(1, dst_port_col - 2), min(dst_port_col + 3, sheet.max_column + 1)):
                header_value = sheet.cell(row=1, column=check_col).value
                header_value2 = sheet.cell(row=2, column=check_col).value
                if header_value:
                    header_str = str(header_value).strip()
                    if header_str == "从":
                        dst_port_from_col = check_col
                    elif header_str == "到":
                        dst_port_to_col = check_col
                if header_value2:
                    header_str2 = str(header_value2).strip()
                    if header_str2 == "从":
                        dst_port_from_col = check_col
                    elif header_str2 == "到":
                        dst_port_to_col = check_col
        
        self.log_message(f"🔍 端口列检测结果: src_from={src_port_from_col}, src_to={src_port_to_col}, dst_from={dst_port_from_col}, dst_to={dst_port_to_col}")
        
        # 合并端口信息
        if src_port_from_col and src_port_to_col:
            src_from = sheet.cell(row=row, column=src_port_from_col).value
            src_to = sheet.cell(row=row, column=src_port_to_col).value
            if src_from and src_to:
                s_from = str(src_from).strip().lower()
                s_to = str(src_to).strip().lower()
                if s_from == s_to:
                    port_val = '1:65535' if s_from in ('any', '不限') else str(src_from)
                else:
                    port_val = f"{src_from}:{src_to}"
                record['src_port'] = self.parse_port_range(port_val) if not any(c in port_val for c in ('any', '不限', ':')) else port_val
                self.log_message(f"✅ 合并源端口: {src_from} -> {src_to} = {record['src_port']}")
        elif 'src_port' in record:
            src_port_val = str(record['src_port']).strip().lower()
            if src_port_val in ('any', '不限'):
                record['src_port'] = '1:65535'
                self.log_message(f"✅ 源端口'any'替换为默认范围: 1:65535")
            elif src_port_val == '1':
                record['src_port'] = '1:65535'
                self.log_message(f"✅ 源端口设置为默认范围: 1:65535")
            else:
                record['src_port'] = self.parse_port_range(record['src_port'])
        
        if dst_port_from_col and dst_port_to_col:
            dst_from = sheet.cell(row=row, column=dst_port_from_col).value
            dst_to = sheet.cell(row=row, column=dst_port_to_col).value
            if dst_from and dst_to:
                d_from = str(dst_from).strip().lower()
                d_to = str(dst_to).strip().lower()
                if d_from == d_to:
                    port_val = '1:65535' if d_from in ('any', '不限') else str(dst_from)
                else:
                    port_val = f"{dst_from}:{dst_to}"
                record['dst_port'] = self.parse_port_range(port_val) if not any(c in port_val for c in ('any', '不限', ':')) else port_val
                self.log_message(f"✅ 合并目的端口: {dst_from} -> {dst_to} = {record['dst_port']}")
        elif 'dst_port' in record:
            dst_port_val = str(record['dst_port']).strip().lower()
            if dst_port_val in ('any', '不限'):
                record['dst_port'] = '1:65535'
                self.log_message(f"✅ 目的端口'any'替换为默认范围: 1:65535")
            elif dst_port_val == '1':
                # 检查相邻列是否有到值
                dst_port_col = col_indices.get('dst_port', 0)
                if dst_port_col > 0:
                    next_col_val = sheet.cell(row=row, column=dst_port_col + 1).value
                    if next_col_val and str(next_col_val) != '1':
                        record['dst_port'] = f"1:{next_col_val}"
                        self.log_message(f"✅ 目的端口修正为范围: 1 -> {next_col_val} = {record['dst_port']}")
            else:
                record['dst_port'] = self.parse_port_range(record['dst_port'])
    
    def process_merged_cells(self, sheet):
        """处理合并单元格"""
        merged_ranges = list(sheet.merged_cells.ranges)
        for merged_range in merged_ranges:
            min_col, min_row, max_col, max_row = merged_range.bounds
            top_left = sheet.cell(row=min_row, column=min_col).value
            for row in range(min_row, max_row + 1):
                for col in range(min_col, max_col + 1):
                    # 直接设置值，不检查是否为合并单元格
                    try:
                        sheet.cell(row=row, column=col).value = top_left
                    except:
                        pass  # 如果设置失败就跳过
        
        # 取消合并
        for merged_range in merged_ranges:
            try:
                sheet.unmerge_cells(str(merged_range))
            except:
                pass  # 如果取消合并失败就跳过
    
    def parse_row_data(self, sheet, row: int, col_indices: Dict[str, int], primary_ip_field: str = None) -> Optional[Dict]:
        """解析单行数据"""
        try:
            # 设置当前处理行号
            self.current_processing_row = row
            # 保存列索引映射，供承载网处理使用
            self.current_col_indices = col_indices
            
            record = {}
            
            # 首先从Excel中读取基础数据
            self.log_message(f"🔍 parse_row_data: 开始读取第{row}行数据，col_indices: {self.current_col_indices}")
            for field_name, col_idx in self.current_col_indices.items():
                cell_value = sheet.cell(row=row, column=col_idx).value
                self.log_message(f"🔍 parse_row_data: {field_name}: 列{col_idx} -> {cell_value}")
                if cell_value is not None:
                    # Clean special characters from cell value
                    cleaned_value = str(cell_value).replace('\n', ',').replace('\r', '').replace('\t', ' ').strip()
                    # Fix port fields that start with comma due to newline replacement
                    if field_name in ['src_port', 'dst_port'] and cleaned_value.startswith(','):
                        cleaned_value = cleaned_value[1:].strip()  # Remove leading comma
                    record[field_name] = cleaned_value
                    self.log_message(f"DEBUG: Cleaned {field_name}: {repr(cell_value)} -> {repr(cleaned_value)}")
                    self.log_message(f"  parse_row_data: {field_name}  {record[field_name]}")
                else:
                    self.log_message(f"❌ parse_row_data: {field_name} 是 None")
            
            self.log_message(f"🔍 parse_row_data: record: {record}")
            
            # 数据验证：检查是否有有效的IP地址
            src_addr = record.get('src_addr', '')
            dst_addr = record.get('dst_addr', '')
            
            if not src_addr and not dst_addr:
                self.log_message(f"⚠️ 跳过无效数据行: 第{row}行，源地址和目的地址都为空")
                return None
            
            # 展开IP范围
            if src_addr and '-' in src_addr:
                expanded_src = self.expand_ip_range(src_addr)
                record['src_addr'] = expanded_src
                self.log_message(f"✅ 展开源地址IP范围: {src_addr} -> {expanded_src}")
            
            if dst_addr and '-' in dst_addr:
                expanded_dst = self.expand_ip_range(dst_addr)
                record['dst_addr'] = expanded_dst
                self.log_message(f"✅ 展开目的地址IP范围: {dst_addr} -> {expanded_dst}")
            
            # 清洗地址/nat字段中的中文文本和非IP内容（端口字段不参与清洗）
            import re
            for field in ['src_addr', 'dst_addr', 'src_nat', 'dst_nat']:
                val = record.get(field, '')
                if val and re.search(r'[\u4e00-\u9fff]|\(VIP\)|（VIP）|、|IP[：:]|域[：: ]', str(val)):
                    # 先处理换行和分隔符，再清洗中文
                    cleaned = str(val).replace('\n', ',').replace('\r', '').replace(';', ',').replace('、', ',').replace('，', ',')
                    cleaned = re.sub(r'[\u4e00-\u9fff（）()：:【】\s]+|\(VIP\)|（VIP）|VIP|IP[：:]|网段[：:]|[A-Z]域[：: ]*', '', cleaned)
                    # 如果清洗后仍有字母前缀(如M10.115.xx)，提取纯IP/CIDR
                    if re.search(r'[A-Za-z]', cleaned):
                        ip_matches = re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?', cleaned)
                        if ip_matches:
                            cleaned = ','.join(ip_matches)
                    cleaned = cleaned.strip(',;，；、\n ')
                    if cleaned:
                        self.log_message(f"🧹 清洗 {field}: '{val}' -> '{cleaned}'")
                        record[field] = cleaned
            
            # 检查端口中是否包含ICMP，需要生成额外记录
            dst_port = record.get('dst_port', '')
            if dst_port and ('ICMP' in dst_port.upper() or 'ICPM' in dst_port.upper()):  # 处理拼写错误
                self.log_message(f"🔍 检测到ICMP端口: {dst_port}，需要生成ICMP记录")
                record['needs_icmp'] = True  # 标记需要生成ICMP记录
            else:
                record['needs_icmp'] = False
            
            # 特殊处理：合并协议数据（动态检查协议列位置）
            current_row = getattr(self, 'current_processing_row', 4)
            if hasattr(self, 'current_sheet'):
                # 检查protocol字段映射的列和相邻列
                protocol_col = self.current_col_indices.get('protocol', 8)  # 默认第8列
                app_protocol_col = self.current_col_indices.get('app_protocol', 9)  # 默认第9列

                # 有效协议值列表
                valid_protocols = {'tcp', 'udp', 'icmp'}

                # 检查protocol列和app_protocol列的数据
                protocol_value = self.current_sheet.cell(row=current_row, column=protocol_col).value
                app_protocol_value = self.current_sheet.cell(row=current_row, column=app_protocol_col).value

                if protocol_value or app_protocol_value:
                    protocol_str = str(protocol_value).strip() if protocol_value else ''
                    app_protocol_str = str(app_protocol_value).strip() if app_protocol_value else ''

                    self.log_message(f"🔍 协议数据: protocol列={repr(protocol_str)}, app_protocol列={repr(app_protocol_str)}")

                    # 协议合并逻辑
                    if protocol_str.lower() in valid_protocols:
                        record['protocol'] = protocol_str.upper()
                        self.log_message(f"✅ 使用protocol列协议: {protocol_str}")
                    elif app_protocol_str.lower() in valid_protocols:
                        record['protocol'] = app_protocol_str.upper()
                        self.log_message(f"✅ 使用app_protocol列协议: {app_protocol_str}")
                    elif protocol_str.lower() in ['必填']:
                        record['protocol'] = 'TCP'
                        self.log_message(f"✅ protocol列为必填，默认TCP")
                    elif protocol_str and '.' in protocol_str:
                        record['protocol'] = 'TCP'
                        self.log_message(f"✅ protocol列是IP地址，默认TCP")
                    else:
                        # 无法识别时默认TCP
                        record['protocol'] = 'TCP'
                        self.log_message(f"✅ 无法识别协议 '{protocol_str}'，默认TCP")
            
            # 特殊处理：检查目的地址映射IP列（哈池文件的特殊情况）
            if not record.get('dst_addr') or not record.get('dst_addr').strip():
                if hasattr(self, 'current_sheet'):
                    # 检查第6列（目的地址对应的映射IP）
                    dst_mapping_ip = self.current_sheet.cell(row=current_row, column=6).value
                    if dst_mapping_ip and str(dst_mapping_ip).strip():
                        record['dst_addr'] = str(dst_mapping_ip).strip()
                        self.log_message(f"✅ 使用目的地址映射IP列作为dst_addr: {record['dst_addr']}")
            
            # 检查是否是分开的端口格式（从xx到xx）
            # 直接检查表头中的"从"和"到"列
            src_port_from_col = None
            src_port_to_col = None
            dst_port_from_col = None
            dst_port_to_col = None
            
            # 查找"从"和"到"列的位置
            for col in range(1, min(sheet.max_column + 1, 25)):  # 限制检查范围
                # 检查第1行和第2行的表头
                header_row1 = sheet.cell(row=1, column=col).value
                header_row2 = sheet.cell(row=2, column=col).value
                
                # 检查第2行的"从"和"到"
                if header_row2:
                    header_str = str(header_row2).strip()
                    src_port_col = self.current_col_indices.get('src_port', 0)
                    dst_port_col = self.current_col_indices.get('dst_port', 0)
                    if header_str == "从":
                        if header_row1:
                            header1_str = str(header_row1).strip()
                            if "源端口" in header1_str:
                                src_port_from_col = col
                            elif "目的端口" in header1_str:
                                dst_port_from_col = col
                        # 回退：按列位置判断
                        if col == src_port_col:
                            src_port_from_col = col
                        elif col == dst_port_col:
                            dst_port_from_col = col
                    elif header_str == "到":
                        if header_row1:
                            header1_str = str(header_row1).strip()
                            if "源端口" in header1_str:
                                src_port_to_col = col
                            elif "目的端口" in header1_str:
                                dst_port_to_col = col
                        # 回退：按列位置判断
                        if col == src_port_col + 1:
                            src_port_to_col = col
                        elif col == dst_port_col + 1:
                            dst_port_to_col = col
            
            self.log_message(f"🔍 端口列检测结果: src_from={src_port_from_col}, src_to={src_port_to_col}, dst_from={dst_port_from_col}, dst_to={dst_port_to_col}")
            
            # 合并端口信息
            if src_port_from_col and src_port_to_col:
                try:
                    src_from = sheet.cell(row=row, column=src_port_from_col).value
                    src_to = sheet.cell(row=row, column=src_port_to_col).value
                    if src_from and src_to:
                        s_from = str(src_from).strip().lower()
                        s_to = str(src_to).strip().lower()
                        if s_from == s_to:
                            port_val = '1:65535' if s_from in ('any', '不限') else str(src_from)
                        else:
                            port_val = f"{src_from}:{src_to}"
                        record['src_port'] = self.parse_port_range(port_val) if not any(c in port_val for c in ('any', '不限', ':')) else port_val
                        self.log_message(f"✅ 合并源端口: {src_from} -> {src_to} = {record['src_port']}")
                except Exception as e:
                    self.log_message(f"⚠️ 合并源端口时出错: {e}")
            
            if dst_port_from_col and dst_port_to_col:
                try:
                    dst_from = sheet.cell(row=row, column=dst_port_from_col).value
                    dst_to = sheet.cell(row=row, column=dst_port_to_col).value
                    if dst_from and dst_to:
                        d_from = str(dst_from).strip().lower()
                        d_to = str(dst_to).strip().lower()
                        if d_from == d_to:
                            port_val = '1:65535' if d_from in ('any', '不限') else str(dst_from)
                        else:
                            port_val = f"{dst_from}:{dst_to}"
                        record['dst_port'] = self.parse_port_range(port_val) if not any(c in port_val for c in ('any', '不限', ':')) else port_val
                        self.log_message(f"✅ 合并目的端口: {dst_from} -> {dst_to} = {record['dst_port']}")
                except Exception as e:
                    self.log_message(f"⚠️ 合并目的端口时出错: {e}")
            
            # 添加行号信息
            record['row_number'] = row
            # 设置标黄端，供后续VPC拆分使用
            if primary_ip_field:
                record['highlighted_side'] = primary_ip_field
            
            # 根据IP地址查找业务系统
            biz_system, vpc_name = self.find_business_system(record, primary_ip_field=primary_ip_field)
            record['business_system'] = biz_system
            record['vpc_name'] = vpc_name or '默认VPC'
            
            # 获取防火墙名称
            firewall_name = self.get_firewall_name_for_record(record, primary_ip_field=primary_ip_field)
            record['firewall_name'] = firewall_name or ''
            
            # 拆分包含ICMP的端口记录（在设置默认值之前进行）
            self.log_message(f"🔍 检查ICMP拆分: dst_port='{record.get('dst_port', '')}'")
            
            # 在 split_icmp_ports 之前清除 needs_icmp 标记，避免后续重复生成
            record['needs_icmp'] = False
            split_records = self.split_icmp_ports(record)
            
            # 设置默认值
            record = self.set_default_values(record)
            
            # 处理承载网映射
            if record.get('network_type') == '承载网' or self.is_carrier_network_row(getattr(self, 'current_processing_row', 4), self.current_sheet):
                record = self.process_carrier_network_mapping(record)
            else:
                # 检查是否是承载网但网络类型字段缺失
                current_row = getattr(self, 'current_processing_row', 4)
                if hasattr(self, 'current_sheet'):
                    # 手动检查网络类型
                    network_type_col = self.current_col_indices.get('network_type', 21)
                    network_type_value = self.current_sheet.cell(row=current_row, column=network_type_col).value
                    if network_type_value and str(network_type_value).strip() == '承载网':
                        self.log_message(f"✅ 手动检测到承载网模式: {network_type_value}")
                        record['network_type'] = '承载网'
                        
                        # 手动读取承载网数据（nat列 = 地址列 + 1）
                        if 'src_addr' in self.current_col_indices:
                            src_nat_col = self.current_col_indices['src_addr'] + 1
                            src_nat_value = self.current_sheet.cell(row=current_row, column=src_nat_col).value
                            if src_nat_value:
                                record['src_nat'] = str(src_nat_value).strip()
                                self.log_message(f"✅ 手动读取 src_nat: {record['src_nat']}")
                        
                        if 'dst_addr' in self.current_col_indices:
                            dst_nat_col = self.current_col_indices['dst_addr'] + 1
                            dst_nat_value = self.current_sheet.cell(row=current_row, column=dst_nat_col).value
                            if dst_nat_value:
                                record['dst_nat'] = str(dst_nat_value).strip()
                                self.log_message(f"✅ 手动读取 dst_nat: {record['dst_nat']}")
                        
                        record = self.process_carrier_network_mapping(record)
            
            # 设置规则名称
            if not record.get('name', '').strip():
                rule_name = self.generate_rule_name(record)
                record['name'] = rule_name
            
            # 如果拆分了多条记录，返回第一条（parse_row_data只返回单条记录）
            # 其余记录需要在调用处处理
            if len(split_records) > 1:
                # 将额外记录存储到某个地方，供后续处理
                if not hasattr(self, 'additional_records'):
                    self.additional_records = []
                
                # 对额外记录也进行默认值设置
                for i in range(1, len(split_records)):
                    extra_record = split_records[i]
                    extra_record = self.set_default_values(extra_record)
                    # 处理承载网映射
                    if extra_record.get('network_type') == '承载网' or self.is_carrier_network_row(getattr(self, 'current_processing_row', 4), self.current_sheet):
                        extra_record = self.process_carrier_network_mapping(extra_record)
                    # 设置规则名称
                    if not extra_record.get('name', '').strip():
                        rule_name = self.generate_rule_name(extra_record)
                        extra_record['name'] = rule_name
                    
                    self.additional_records.append(extra_record)
                
                self.log_message(f"🔄 生成了 {len(split_records)-1} 条额外记录（ICMP拆分）")
                
                # 确保返回的第一条记录也经过默认值设置
                first_record = split_records[0]
                first_record = self.set_default_values(first_record)
                # 处理承载网映射
                if first_record.get('network_type') == '承载网' or self.is_carrier_network_row(getattr(self, 'current_processing_row', 4), self.current_sheet):
                    first_record = self.process_carrier_network_mapping(first_record)
                # 设置规则名称
                if not first_record.get('name', '').strip():
                    rule_name = self.generate_rule_name(first_record)
                    first_record['name'] = rule_name
                
                return first_record
            
            return record
            
        except Exception as e:
            self.log_message(f"解析第 {row} 行数据时出错: {e}")
            return None
    
    def split_icmp_ports(self, record: Dict) -> List[Dict]:
        """拆分包含ICMP的端口记录

        当端口字段包含"22,ICMP,3306,1521,1525"这样的混合格式时：
        - 拆分为TCP记录（端口 22,3306,1521,1525）和ICMP记录（无端口）
        - 确保两个记录都有正确的协议设置

        Args:
            record: 原始记录

        Returns:
            拆分后的记录列表，可能包含多条记录
        """
        try:
            dst_port = record.get('dst_port', '')
            src_port = record.get('src_port', '')
            protocol = record.get('protocol', '').upper()

            if protocol == 'ICMP':
                return [record]

            def split_port_field(port_str):
                if not port_str:
                    return [], []
                parts = [p.strip() for p in re.split(r'[,，;、\n]', port_str) if p.strip()]
                icmp_parts = [p for p in parts if p.upper() == 'ICMP']
                other_parts = [p for p in parts if p.upper() != 'ICMP']
                return icmp_parts, other_parts

            dst_icmp, dst_other = split_port_field(dst_port)
            src_icmp, src_other = split_port_field(src_port)

            has_icmp_in_ports = bool(dst_icmp) or bool(src_icmp)

            if not has_icmp_in_ports:
                return [record]

            result_records = []

            # 创建TCP记录（当有非ICMP端口时）
            has_tcp_ports = bool(dst_other) or bool(src_other)
            if has_tcp_ports:
                tcp_record = record.copy()
                if protocol not in ('ICMP',):
                    tcp_record['protocol'] = protocol or 'TCP'
                else:
                    tcp_record['protocol'] = 'TCP'
                tcp_record['dst_port'] = ','.join(dst_other) if dst_other else (
                    record.get('dst_port', '1:65535'))
                if not dst_other:
                    tcp_record['dst_port'] = '1:65535'
                result_records.append(tcp_record)

            # 创建ICMP记录
            icmp_record = record.copy()
            icmp_record['protocol'] = 'ICMP'
            icmp_record['src_port'] = ''
            icmp_record['dst_port'] = ''
            result_records.append(icmp_record)

            self.log_message(
                f"✅ 拆分ICMP端口记录: 原端口={dst_port} -> "
                f"TCP记录={'是' if has_tcp_ports else '否'} + ICMP记录"
            )

            return result_records

        except Exception as e:
            self.log_message(f"❌ 拆分ICMP端口记录时出错: {e}")
            return [record]
    
    def is_carrier_network_row(self, row: int, sheet) -> bool:
        """检查指定行是否为承载网行（检查第15列的网络类型）"""
        try:
            network_type_val = sheet.cell(row=row, column=15).value
            return str(network_type_val).strip() == '承载网'
        except Exception:
            return False
    
    def process_carrier_network_mapping(self, record: Dict) -> Dict:
        """处理承载网映射：当网络类型为承载网时，使用承载网地址作为源地址"""
        try:
            # 获取源地址和目的地址的承载网地址
            src_nat = record.get('src_nat', '').strip()
            dst_nat = record.get('dst_nat', '').strip()
            
            # 优先使用record中的network_type字段
            network_type = record.get('network_type', '').strip()
            
            # 如果record中没有network_type，再尝试从Excel第14列获取
            if not network_type and hasattr(self, 'current_workbook') and hasattr(self, 'current_sheet'):
                current_row = getattr(self, 'current_processing_row', 4)
                try:
                    # 先尝试智能表头检测到的列
                    if hasattr(self, 'current_col_indices') and 'network_type' in self.current_col_indices:
                        network_type_col = self.current_col_indices['network_type'] + 1  # openpyxl是1-based
                        network_type_val = self.current_sheet.cell(row=current_row, column=network_type_col).value
                        network_type = str(network_type_val).strip() if network_type_val else ''
                    else:
                        # 回退到第14列（兼容旧文件）
                        network_type_val = self.current_sheet.cell(row=current_row, column=14).value
                        network_type = str(network_type_val).strip() if network_type_val else ''
                except Exception:
                    pass
            
            # 检查是否为承载网
            if network_type == '承载网':
                self.log_message(f"✅ 检测到承载网模式: {network_type}")
                
                # 如果承载网数据不存在，手动读取
                if not src_nat or not dst_nat:
                    current_row = getattr(self, 'current_processing_row', 4)
                    if hasattr(self, 'current_sheet'):
                        # 手动读取承载网数据 - 使用动态列映射
                        if not src_nat:
                            # 源地址对应的映射IP列，通常在源地址列的下一列
                            src_addr_col = self.current_col_indices.get('src_addr', 0)
                            src_nat_col = src_addr_col + 1  # 源地址列的下一列
                            src_nat_value = self.current_sheet.cell(row=current_row, column=src_nat_col).value
                            if src_nat_value:
                                src_nat = str(src_nat_value).strip()
                                # 清洗中文前缀
                                src_nat = self._clean_chinese_prefix(src_nat)
                                record['src_nat'] = src_nat
                                self.log_message(f"✅ 手动读取 src_nat: {src_nat}")
                        
                        if not dst_nat:
                            # 目的地址对应的映射IP列，通常在目的地址列的下一列
                            dst_addr_col = self.current_col_indices.get('dst_addr', 0)
                            dst_nat_col = dst_addr_col + 1  # 目的地址列的下一列
                            dst_nat_value = self.current_sheet.cell(row=current_row, column=dst_nat_col).value
                            if dst_nat_value:
                                dst_nat = str(dst_nat_value).strip()
                                # 清洗中文前缀
                                dst_nat = self._clean_chinese_prefix(dst_nat)
                                record['dst_nat'] = dst_nat
                                self.log_message(f"✅ 手动读取 dst_nat: {dst_nat}")
                
                # 获取当前行的标黄信息，确定哪端是本端（标黄的）
                current_row = getattr(self, 'current_processing_row', 4)
                highlighted_cols = []
                
                if hasattr(self, 'current_sheet'):
                    # 检查源地址和目的地址列是否标黄
                    src_addr_col = self.current_col_indices.get('src_addr', 0)
                    dst_addr_col = self.current_col_indices.get('dst_addr', 0)
                    
                    for col_idx in [src_addr_col, dst_addr_col]:
                        cell = self.current_sheet.cell(row=current_row, column=col_idx)
                        if hasattr(cell, 'fill') and hasattr(cell.fill, 'start_color') and cell.fill.start_color.index in ['FFFF00', 'FFFFFF00']:
                            highlighted_cols.append(col_idx)
                
                # 根据标黄情况确定本端和对端
                src_addr_col = self.current_col_indices.get('src_addr', 0)
                dst_addr_col = self.current_col_indices.get('dst_addr', 0)
                src_nat_col = self.current_col_indices.get('src_nat', 0)
                dst_nat_col = self.current_col_indices.get('dst_nat', 0)
                
                src_highlighted = src_addr_col in highlighted_cols or src_nat_col in highlighted_cols
                dst_highlighted = dst_addr_col in highlighted_cols or dst_nat_col in highlighted_cols
                
                if src_highlighted and not dst_highlighted:
                    # 源地址标黄，源地址是本端，目的地址是对端
                    self.log_message(f"✅ 承载网模式：源地址标黄，源地址是本端，目的地址是对端")
                    
                    # 本端地址不变（源地址保持原值）
                    # 获取对端（目的地址）的承载网地址
                    if dst_nat:
                        record['dst_addr'] = dst_nat
                        self.log_message(f"✅ 承载网模式：使用目的地址承载网 {dst_nat} 作为目的地址")
                    else:
                        self.log_message(f"⚠️ 承载网模式：目的地址无承载网地址，保持原目的地址")
                        
                elif dst_highlighted and not src_highlighted:
                    # 目的地址标黄，目的地址是本端，源地址是对端
                    self.log_message(f"✅ 承载网模式：目的地址标黄，目的地址是本端，源地址是对端")
                    
                    # 本端地址不变（目的地址保持原值）
                    # 获取对端（源地址）的承载网地址
                    if src_nat:
                        record['src_addr'] = src_nat
                        self.log_message(f"✅ 承载网模式：使用源地址承载网 {src_nat} 作为源地址")
                    else:
                        self.log_message(f"⚠️ 承载网模式：源地址无承载网地址，保持原源地址")
                        
                elif src_highlighted and dst_highlighted:
                    # Two ends highlighted, need to generate two records
                    self.log_message(f"Carrier network mode: Both ends highlighted, need to generate two records")
                    
                    # For carrier network mode with dual-highlight:
                    # - Highlighted end is always local: keep business address  
                    # - Remote end: use carrier network address (mapping)
                    
                    # In dual-highlight processing, each record will have highlighted_side field
                    # indicating which end is the highlighted (local) end for this specific record
                    highlighted_side = record.get('highlighted_side', '')
                    
                    if highlighted_side in ('src_addr', 'src_nat'):
                        ...
                        if dst_nat:
                            record['dst_addr'] = dst_nat
                            ...
                    elif highlighted_side in ('dst_addr', 'dst_nat'):
                        ...
                        if src_nat:
                            original_src = record['src_addr']
                            record['src_addr'] = src_nat
                    else:
                        # No highlighted_side information, this shouldn't happen in dual-highlight processing
                        self.log_message(f"Carrier network mode: No highlighted_side info, keeping both business addresses as fallback")
                else:
                    # 都没标黄，根据承载网地址判断本端和对端
                    self.log_message(f"⚠️ 承载网模式：未检测到标黄，根据承载网地址判断本端和对端")
                    
                    # 判断逻辑：哪端有承载网地址，哪端就是对端
                    if src_nat and not dst_nat:
                        # 只有源地址有承载网地址，说明源地址是对端，目的地址是本端
                        # 替换源地址（对端地址）
                        record['src_addr'] = src_nat
                        self.log_message(f"✅ 承载网模式：源地址有承载网地址，替换源地址为 {src_nat}")
                        # Only destination address has carrier network address, description says destination address is remote end, source address is local end
                        # Replace destination address (remote address)
                        record['dst_addr'] = dst_nat
                        self.log_message(f"Carrier network mode: Destination address has carrier network address, replace destination address with {dst_nat}")
                    elif src_nat and dst_nat:
                        # Two ends have carrier network addresses, keep original
                        self.log_message(f"Carrier network mode: Both ends have carrier network addresses, keep original addresses")
                    else:
                        # Both ends have no carrier network addresses, keep original
                        self.log_message(f"Carrier network mode: Both ends have no carrier network addresses, keep original addresses")
            else:
                self.log_message(f"Network type: {network_type}, non-carrier network mode")
                
            return record
            
        except Exception as e:
            self.log_message(f"Error processing carrier network mapping: {e}")
            return record
    
    def is_ip_in_vpc(self, ip_addr: str, vpc_name: str) -> bool:
        """检查IP地址是否属于指定VPC"""
        try:
            if not ip_addr or not vpc_name:
                return False

            # 处理多个IP地址
            ip_str = ip_addr.replace('\n', ',').replace('、', ',').replace('，', ',').replace(';', ',')
            ip_list = [ip.strip() for ip in ip_str.split(',') if ip.strip()]
            
            for ip in ip_list:
                business_system, matched_vpc = self.match_ip_to_vpc(ip)
                if matched_vpc == vpc_name:
                    return True
            
            return False
            
        except Exception as e:
            self.log_message(f"❌ 检查IP归属时出错: {e}")
            return False
    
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
            # 承载网地址通常有特定规律，如10.250.x.x, 10.255.x.x等
            try:
                ip_obj = ipaddress.IPv4Address(peer_ip.split(',')[0].strip())  # 处理多个IP的情况
                
                # 检查是否是常见的承载网段
                carrier_networks = [
                    ipaddress.IPv4Network('10.250.0.0/16'),
                    ipaddress.IPv4Network('10.255.0.0/16'),
                    ipaddress.IPv4Network('10.254.0.0/16'),
                    ipaddress.IPv4Network('10.253.0.0/16'),
                    ipaddress.IPv4Network('10.252.0.0/16'),
                    ipaddress.IPv4Network('172.21.0.0/16'),
                ]
                
                for network in carrier_networks:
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
    
    def set_default_values(self, record: Dict) -> Dict:
        try:
            # 标准化协议：无法识别时默认TCP
            protocol = record.get('protocol', '').strip().upper()
            valid_protocols = {'TCP', 'UDP', 'ICMP'}
            protocol_mapping = {
                'TCP': 'TCP',
                'UDP': 'UDP',
                'ICMP': 'ICMP',
                'HTTP': 'TCP',
                'HTTPS': 'TCP',
                'FTP': 'TCP',
                'SSH': 'TCP'
            }
            if not protocol:
                record['protocol'] = 'TCP'
            else:
                mapped = protocol_mapping.get(protocol)
                if mapped:
                    record['protocol'] = mapped
                else:
                    record['protocol'] = 'TCP'
                    self.log_message(f"⚠️ 无法识别协议 '{protocol}'，默认TCP")
            
            # IP subnet merging to reduce output size
#             src_addr = record.get('src_addr', '').strip()
#             dst_addr = record.get('dst_addr', '').strip()
#             
#             if src_addr:
#                 merged_src = self.merge_ips_to_subnets(src_addr)
#                 if merged_src != src_addr:
#                     self.log_message(f"IP subnet merging: {src_addr} -> {merged_src}")
#                 record['src_addr'] = merged_src
#             
#             if dst_addr:
#                 merged_dst = self.merge_ips_to_subnets(dst_addr)
#                 if merged_dst != dst_addr:
#                     self.log_message(f"IP subnet merging: {dst_addr} -> {merged_dst}")
#                 record['dst_addr'] = merged_dst
#             
#             
            # IP subnet merging to reduce output size
#             
#             
#             
#             
            # ICMP协议不需要设置端口
            is_icmp = record.get('protocol', '').upper() == 'ICMP'
            if is_icmp:
                # ICMP记录不设置端口
                record['src_port'] = ''
                record['dst_port'] = ''
            else:
                # 非ICMP协议的端口处理
                # 源端口严格固定为1:65535（英文冒号），不要any
                if not record.get('src_port', '').strip():
                    record['src_port'] = '1:65535'
                else:
                    # 即使有值也要覆盖为固定值
                    record['src_port'] = '1:65535'
                
                # 处理目的端口（可能是复合格式）
                dst_port = record.get('dst_port', '').strip()
                if dst_port:
                    record['dst_port'] = self.parse_port_range(dst_port)
                else:
                    # 如果没有目的端口，使用源端口的值
                    src_port = record.get('src_port', '').strip()
                    if src_port:
                        record['dst_port'] = self.parse_port_range(src_port)
                    else:
                        record['dst_port'] = '1:65535'
            
            # Set default behavior - distinguish by business system
            business_system = record.get('business_system', '')
            if '思特奇' in business_system:
                record['action'] = '允许'
            else:
                record['action'] = 'ALLOW'
            
            # Set IP version to V4
            record['ip_version'] = 'V4'
            
            # Add direction information to remark if available
            direction = record.get('direction', '')
            remark = record.get('remark', '')
            if direction and direction.strip():
                if remark and remark.strip():
                    # Combine existing remark with direction
                    record['remark'] = f"{remark} ({direction})"
                else:
                    # Use direction as remark if no existing remark
                    record['remark'] = direction
            
            return record
            
        except Exception as e:
            self.log_message(f"Set default values error: {e}")
            return record
    
    def merge_ips_to_subnets(self, ip_str: str) -> str:
        """将IP地址列表合并为最优子网"""
        if not ip_str or ip_str.strip() == '' or ip_str.strip() == 'any':
            return ip_str
        
        import ipaddress
        
        try:
            # 解析IP地址列表
            ips = []
            # Handle both comma and newline separators
            ip_separators = [',', '\n']
            for separator in ip_separators:
                ip_str = ip_str.replace(separator, ',')
            
            for ip in ip_str.split(','):
                ip = ip.strip()
                if ip and ip != 'any':
                    try:
                        ips.append(ipaddress.IPv4Address(ip))
                    except ValueError:
                        # 如果不是单个IP，检查是否已经是子网格式
                        try:
                            network = ipaddress.IPv4Network(ip, strict=False)
                            if network.prefixlen < 32:
                                ips.append(network)  # 已经是子网，保持原样
                        except:
                            continue
            
            if not ips:
                return ip_str
            
            # 分离单个IP和子网
            single_ips = []
            networks = []
            
            for ip in ips:
                if isinstance(ip, ipaddress.IPv4Address):
                    single_ips.append(ip)
                else:
                    networks.append(ip)
            
            # 对单个IP进行排序和合并
            if single_ips:
                single_ips.sort()
                
                # 使用ipaddress.summarize_address_range生成最优子网
                summarized_networks = []
                i = 0
                while i < len(single_ips):
                    j = i
                    # 找到连续的IP范围
                    while j + 1 < len(single_ips) and int(single_ips[j + 1]) == int(single_ips[j]) + 1:
                        j += 1
                    
                    # 生成子网
                    if i != j:  # 有连续范围
                        summarized = ipaddress.summarize_address_range(single_ips[i], single_ips[j])
                        summarized_networks.extend(summarized)
                    else:  # 单个IP
                        summarized_networks.append(single_ips[i])
                    
                    i = j + 1
                
                # 合并所有网络
                all_networks = networks + summarized_networks
            else:
                all_networks = networks
            
            # 转换为字符串格式
            result = []
            for item in all_networks:
                if isinstance(item, ipaddress.IPv4Network):
                    if item.prefixlen == 32:
                        result.append(str(item.network_address))
                    else:
                        result.append(str(item))
                else:
                    result.append(str(item))
            
            merged_result = ','.join(result)
            
            if merged_result != ip_str:
                self.log_message(f"✅ IP子网合并: {ip_str} -> {merged_result}")
            
            return merged_result
            
        except Exception as e:
            self.log_message(f"❌ IP子网合并失败: {e}")
            return ip_str
    
    def generate_icmp_record(self, record: Dict) -> Dict:
        """生成ICMP协议记录（无端口）"""
        try:
            icmp_record = record.copy()
            icmp_record['protocol'] = 'ICMP'
            icmp_record['src_port'] = ''
            icmp_record['dst_port'] = ''
            icmp_record['needs_icmp'] = False  # 避免重复生成
            
            # 重新生成规则名称
            icmp_record['name'] = self.generate_rule_name(icmp_record)
            
            self.log_message(f"✅ 生成ICMP记录: 协议={icmp_record['protocol']}, 端口已清空")
            return icmp_record
            
        except Exception as e:
            self.log_message(f"❌ 生成ICMP记录失败: {e}")
            return None
    
    def process_single_record(self, record: Dict, row: int, col_indices: Dict) -> Optional[Dict]:
        """处理单条记录的完整流程"""
        try:
            # 处理其他字段（端口、协议等）
            record = self.set_default_values(record)
            
            # 处理ICMP拆分
            split_records = self.split_icmp_ports(record)
            if len(split_records) > 1:
                # 如果拆分了多条记录，只返回第一条（网段记录不需要ICMP拆分）
                return split_records[0]
            
            # 处理承载网映射
            if record.get('network_type') == '承载网' or self.is_carrier_network_row(row, getattr(self, 'current_sheet', None)):
                record = self.process_carrier_network_mapping(record)
            
            # 获取防火墙名称
            firewall_name = self.get_firewall_name_for_record(record)
            record['firewall_name'] = firewall_name
            
            return record
            
        except Exception as e:
            self.log_message(f"❌ 处理单条记录时出错: {e}")
            return None
    
    
    def clean_icmp_from_ports(self, port_str: str) -> str:
        """从端口字符串中移除ICMP/ICPM，只保留真正的端口号"""
        if not port_str:
            return port_str
        
        import re
        # 移除ICMP/ICPM及其周围的分隔符
        cleaned = re.sub(r'[,\s、，]*(?:ICMP|ICPM)[,\s、，]*', ',', port_str)
        
        # 清理多余的逗号
        cleaned = re.sub(r',+', ',', cleaned)
        cleaned = cleaned.strip(', ')
        
        # 如果清理后为空，返回默认值
        if not cleaned:
            return '1:65535'
        
        self.log_message(f"✅ 清理ICMP端口: {port_str} -> {cleaned}")
        return cleaned

    def _clean_chinese_prefix(self, val: str) -> str:
        """清洗字符串中的中文前缀，保留纯IP地址"""
        import re
        if not val or not re.search(r'[\u4e00-\u9fff]|域', str(val)):
            return val
        cleaned = str(val).replace('\n', ',').replace('\r', '').replace(';', ',').replace('、', ',').replace('，', ',')
        cleaned = re.sub(r'[\u4e00-\u9fff（）()：:【】\s]+|\(VIP\)|（VIP）|VIP|IP[：:]|网段[：:]|[A-Z]域[：: ]*', '', cleaned)
        if re.search(r'[A-Za-z]', cleaned):
            ip_matches = re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?', cleaned)
            if ip_matches:
                cleaned = ','.join(ip_matches)
        return cleaned.strip(',;，；、\n ')
    
    def expand_ip_range(self, ip_str: str) -> str:
        """展开IP范围，如 10.112.72.50-112 -> 10.112.72.50,10.112.72.51,...,10.112.72.112"""
        if not ip_str:
            return ip_str
        
        import re
        ip_parts = [part.strip() for part in ip_str.replace('\n', ',').replace(';', ',').split(',') if part.strip()]
        expanded_ips = []
        
        for part in ip_parts:
            # 检查是否是IP范围格式（如 10.112.72.50-112）
            range_match = re.match(r'^(\d+\.\d+\.\d+)\.(\d+)-(\d+)$', part.strip())
            if range_match:
                base_ip = range_match.group(1)
                start_octet = int(range_match.group(2))
                end_octet = int(range_match.group(3))
                
                # 展开范围
                for i in range(start_octet, end_octet + 1):
                    expanded_ips.append(f"{base_ip}.{i}")
                
                self.log_message(f"✅ 展开IP范围: {part} -> {len(expanded_ips)}个IP")
            else:
                # 普通IP地址，直接添加
                expanded_ips.append(part.strip())
        
        return ','.join(expanded_ips)
    
    def parse_port_range(self, port_str: str) -> str:
        """解析端口范围，支持多种格式"""
        if not port_str:
            return "1:65535"
        
        port_str = str(port_str).strip()
        
        # 处理"从xx到xx"格式
        if "从" in port_str and "到" in port_str:
            try:
                import re
                numbers = re.findall(r'\d+', port_str)
                if len(numbers) >= 2:
                    start_port = int(numbers[0])
                    end_port = int(numbers[1])
                    return f"{start_port}:{end_port}"
            except:
                pass
        
        # 处理换行符、顿号、中文逗号等分隔符，统一转换为英文逗号
        import re
        port_str = re.sub(r'[\n、，]', ',', port_str)
        
        # 处理逗号分隔的多个端口，同时将 - 范围转为 :
        if ',' in port_str:
            parts = []
            for p in port_str.split(','):
                p = p.strip()
                if not p:
                    continue
                if '-' in p and p.count('-') == 1:
                    p = p.replace('-', ':')
                parts.append(p)
            return ','.join(parts)
        
        # 处理单个端口或简单范围
        if ':' in port_str:
            return port_str
        elif '-' in port_str:
            return port_str.replace('-', ':')
        else:
            return port_str
    
    def parse_single_port(self, port_str: str) -> str:
        """解析端口范围格式，支持'从xx到xx'、'xx-xx'等格式"""
        try:
            if not port_str or port_str.strip() == '':
                return '1:65535'
            
            port_str = port_str.strip()
            
            # 处理换行符、顿号、中文逗号等分隔符，统一转换为英文逗号
            import re
            # 替换换行符、顿号、中文逗号为英文逗号
            port_str = re.sub(r'[\n、，]', ',', port_str)
            
            # 检查是否是范围格式
            if '从' in port_str and '到' in port_str:
                # 格式：从16060到16060
                match = re.search(r'从(\d+)到(\d+)', port_str)
                if match:
                    start_port = int(match.group(1))
                    end_port = int(match.group(2))
                    if start_port == end_port:
                        return str(start_port)  # 单个端口
                    else:
                        return f"{start_port}:{end_port}"  # 端口范围
            
            elif '-' in port_str:
                # 格式：16060-16060
                parts = port_str.split('-')
                if len(parts) == 2:
                    try:
                        start_port = int(parts[0].strip())
                        end_port = int(parts[1].strip())
                        if start_port == end_port:
                            return str(start_port)  # 单个端口
                        else:
                            return f"{start_port}:{end_port}"  # 端口范围
                    except ValueError:
                        pass
            
            elif ':' in port_str:
                # 格式：16060:16060
                parts = port_str.split(':')
                if len(parts) == 2:
                    try:
                        start_port = int(parts[0].strip())
                        end_port = int(parts[1].strip())
                        if start_port == end_port:
                            return str(start_port)  # 单个端口
                        else:
                            return f"{start_port}:{end_port}"  # 端口范围
                    except ValueError:
                        pass
            
            # 处理逗号分隔的多个端口
            if ',' in port_str:
                ports = [p.strip() for p in port_str.split(',') if p.strip()]
                if len(ports) == 1:
                    return ports[0]  # 单个端口
                else:
                    return ','.join(ports)  # 多个端口
            
            # 检查是否是单个数字
            try:
                port_num = int(port_str)
                return str(port_num)  # 单个端口
            except ValueError:
                pass
            
            # 如果都无法解析，返回默认值
            self.log_message(f"⚠️ 无法解析端口格式: '{port_str}'，使用默认值")
            return '1:65535'
            
        except Exception as e:
            self.log_message(f"❌ 解析端口范围时出错: {e}")
            return '1:65535'
    
    def generate_rule_names_for_records(self, records: List[Dict]) -> None:
        """延迟生成规则名称 - 记录暂时不生成名称，留待最终输出阶段统一生成
        
        名称生成逻辑移至 write_data_to_template() 中的 generate_final_rule_names()
        """
        for record in records:
            if not record.get('name', '').strip():
                record['name'] = ''

    def generate_final_rule_names(self, records: List[Dict]) -> List[Dict]:
        """在最终输出阶段批量生成规则名称

        苏研逻辑：按照VPC名称进行递增（程序不关，计数器持续递增）
        思特奇逻辑：全局递增，不随VPC名称变更而变更（程序不关，计数器持续递增）
        """
        from datetime import datetime
        import re

        time_str = datetime.now().strftime("%Y%m%d")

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

    def generate_rule_name(self, record: Dict) -> str:
        """生成规则名称（占位，实际名称在最终输出阶段由 generate_final_rule_names 生成）"""
        return ''
    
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
                return {}
            
            wb = openpyxl.load_workbook(mapping_file, data_only=True)
            vpc_data = {}
            
            # 读取所有工作表
            for sheet_name in wb.sheetnames:
                sheet = wb[sheet_name]
                vpc_data[sheet_name] = {}
                
                # 查找表头行
                header_row = None
                subnet_col = None
                vpc_name_col = None
                
                self.log_message(f"🔍 工作表 '{sheet_name}' 数据分析: 最大行数={sheet.max_row}, 最大列数={sheet.max_column}")
                
                for row in range(1, min(10, sheet.max_row + 1)):
                    row_values = []
                    for col in range(1, sheet.max_column + 1):
                        cell_val = sheet.cell(row=row, column=col).value
                        row_values.append(str(cell_val) if cell_val is not None else "None")
                        
                        if cell_val and isinstance(cell_val, str):
                            if '子网' in cell_val or '网段' in cell_val:
                                subnet_col = col
                                header_row = row
                                self.log_message(f"  🔍 找到子网列: 第{row}行第{col}列 -> '{cell_val}'")
                            elif ('VPC' in cell_val or '名称' in cell_val) and not vpc_name_col:
                                vpc_name_col = col
                                self.log_message(f"  🔍 找到VPC名称列: 第{row}行第{col}列 -> '{cell_val}'")
                    
                    self.log_message(f"  📋 第{row}行数据: {row_values}")
                    
                    if header_row and subnet_col and vpc_name_col:
                        break
                
                self.log_message(f"🔍 表头检测结果: header_row={header_row}, subnet_col={subnet_col}, vpc_name_col={vpc_name_col}")
                
                if header_row and subnet_col and vpc_name_col:
                    # 读取数据行
                    for row in range(header_row + 1, sheet.max_row + 1):
                        subnet = sheet.cell(row=row, column=subnet_col).value
                        vpc_name = sheet.cell(row=row, column=vpc_name_col).value
                        
                        if subnet and vpc_name:
                            # 处理多行子网（用换行符分隔）
                            subnet_str = str(subnet).strip()
                            vpc_name_str = str(vpc_name).strip()
                            
                            # 按换行符分割多个子网
                            subnets = subnet_str.replace('\r\n', '\n').split('\n')
                            
                            for sub in subnets:
                                sub = sub.strip()
                                if sub:  # 确保不是空字符串
                                    vpc_data[sheet_name][sub] = vpc_name_str
                                    self.log_message(f"  加载子网: {sub} -> {vpc_name_str}")
                
                self.log_message(f"✅ 加载VPC映射表 '{sheet_name}'，共 {len(vpc_data[sheet_name])} 条记录")
            
            wb.close()
            return vpc_data
            
        except Exception as e:
            self.log_message(f"❌ 加载VPC映射表失败: {e}")
            import traceback
            traceback.print_exc()
            return {}
    
    def get_firewall_name_for_record(self, record: Dict, primary_ip_field: str = None) -> str:
        """根据记录获取防火墙名称"""
        try:
            # 确保处理器已加载VPC映射
            if not hasattr(self, 'smart_processor') or not hasattr(self.smart_processor, 'firewall_mapping') or not self.smart_processor.firewall_mapping:
                return ''
            
            # 获取IP地址（与find_business_system相同的逻辑）
            dst_addr = record.get('dst_addr', '')
            src_addr = record.get('src_addr', '')
            src_nat = record.get('src_nat', '')
            dst_nat = record.get('dst_nat', '')
            
            # 如果指定了主要IP字段，优先使用该字段
            if primary_ip_field in ('src_addr', 'src_nat'):
                ip_addresses = [src_addr, src_nat, dst_addr, dst_nat]
            elif primary_ip_field in ('dst_addr', 'dst_nat'):
                ip_addresses = [dst_addr, dst_nat, src_addr, src_nat]
            else:
                ip_addresses = [dst_addr, dst_nat, src_addr, src_nat]

            for ip_addr in ip_addresses:
                if not ip_addr:
                    continue
                
                # 处理多个IP地址的情况，支持逗号、顿号、换行符等分隔符
                ip_str = ip_addr.replace('\n', ',').replace('、', ',').replace('，', ',').replace(';', ',')
                ip_list = [ip.strip() for ip in ip_str.split(',') if ip.strip()]
                
                for ip in ip_list:
                    firewall_name = self.smart_processor.get_firewall_name(ip)
                    if firewall_name:
                        self.log_message(f"✅ IP {ip} 匹配到防火墙: {firewall_name}")
                        return firewall_name
            
            return ''
            
        except Exception as e:
            self.log_message(f"❌ 获取防火墙名称时出错: {e}")
            return ''
    
    def ensure_vpc_mapping_loaded(self):
        """确保VPC映射数据已加载"""
        if not self._vpc_mapping_loaded:
            vpc_mapping_file = self.config.get('vpc_mapping', {}).get('file')
            if vpc_mapping_file and os.path.exists(vpc_mapping_file):
                self.vpc_data = self.load_vpc_mapping(vpc_mapping_file)
                self.log_message(f"✅ 主处理器VPC映射加载完成: {vpc_mapping_file}")
                # 调试：显示VPC数据统计
                total_subnets = sum(len(subnet_map) for subnet_map in self.vpc_data.values())
                self.log_message(f"📊 VPC数据统计: 工作表数={len(self.vpc_data)}, 总子网数={total_subnets}")
                for sheet_name, subnet_map in self.vpc_data.items():
                    self.log_message(f"  工作表 '{sheet_name}': {len(subnet_map)} 条子网")
                self._vpc_mapping_loaded = True
            else:
                self.log_message("⚠️ VPC映射文件未找到或未配置")
                self._vpc_mapping_loaded = True  # 避免重复尝试
    
    
    def match_ip_to_vpc(self, ip_addr: str) -> Tuple[str, str]:
        """将IP地址匹配到VPC - 使用可用的VPC数据"""
        try:
            # 优先使用主处理器的VPC数据
            if hasattr(self, 'processor') and self.processor and hasattr(self.processor, 'vpc_data') and self.processor.vpc_data:
                # 确保VPC映射数据已加载
                if not hasattr(self.processor, '_vpc_mapping_loaded') or not self.processor._vpc_mapping_loaded:
                    self.processor.ensure_vpc_mapping_loaded()
                
                return self._match_ip_to_vpc_direct_with_processor(ip_addr)
            
            # 备用：使用智能处理器的VPC数据
            elif hasattr(self, 'processor') and self.processor and hasattr(self.processor, 'smart_processor') and self.processor.smart_processor:
                smart_processor = self.processor.smart_processor
                if hasattr(smart_processor, 'vpc_data') and smart_processor.vpc_data:
                    self.log_message("🔍 使用智能处理器VPC数据进行匹配")
                    return self._match_ip_to_vpc_direct_with_smart_processor(ip_addr, smart_processor)
            
            # 最后备用：使用默认VPC
            else:
                self.log_message("⚠️ 无可用的VPC数据，使用默认VPC")
                return '默认业务系统', '默认VPC'
            
        except Exception as e:
            self.log_message(f"❌ IP匹配时出错: {e}")
            return '默认业务系统', '默认VPC'
    
    def _match_ip_to_vpc_direct_with_processor(self, ip_addr: str) -> Tuple[str, str]:
        """使用主处理器的VPC数据进行IP匹配"""
        try:
            # 提取IP候选
            try:
                ip_candidates = self.processor._extract_ip_candidates(ip_addr)
            except AttributeError:
                # 如果主处理器没有这个方法，使用备用方法
                ip_candidates = self._extract_ip_candidates_fallback(ip_addr)
            
            self.log_message(f"🔍 从 {ip_addr} 提取出 {len(ip_candidates)} 个IP候选")
            
            # 遍历所有工作表的VPC映射数据
            for sheet_name, subnet_map in self.processor.vpc_data.items():
                for subnet, vpc_name in subnet_map.items():
                    for ip in ip_candidates[:5]:  # 只检查前5个IP以提高性能
                        if self._ip_in_subnet(ip, subnet):
                            self.log_message(f"✅ IP {ip} 匹配到VPC: {vpc_name} (工作表: {sheet_name}, 子网: {subnet})")
                            return sheet_name, vpc_name
            
            # 没有匹配到任何VPC
            self.log_message(f"⚠️ IP {ip_addr} 未匹配到任何VPC，使用默认VPC")
            return '默认业务系统', '默认VPC'
            
        except Exception as e:
            self.log_message(f"❌ 使用主处理器IP匹配时出错: {e}")
            return '默认业务系统', '默认VPC'
    
    def _ip_in_subnet(self, ip: str, subnet: str) -> bool:
        """检查IP或CIDR是否在子网范围内"""
        try:
            import ipaddress
            # 检查输入是否是CIDR格式
            if '/' in ip:
                # 输入是CIDR，转换为网络进行检查
                input_network = ipaddress.IPv4Network(ip, strict=False)
                subnet_addr = ipaddress.IPv4Network(subnet, strict=False)
                # 检查两个网络是否有交集（任一包含或完全包含）
                return input_network.subnet_of(subnet_addr) or subnet_addr.subnet_of(input_network)
            else:
                # 输入是单个IP
                ip_addr = ipaddress.IPv4Address(ip)
                subnet_addr = ipaddress.IPv4Network(subnet, strict=False)
                return ip_addr in subnet_addr
        except Exception:
            return False
    
    def _match_ip_to_vpc_direct_with_smart_processor(self, ip_addr: str, smart_processor) -> Tuple[str, str]:
        """使用智能处理器的VPC数据进行IP匹配"""
        try:
            # 提取IP候选
            try:
                ip_candidates = smart_processor._extract_ip_candidates(ip_addr)
            except AttributeError:
                # 如果智能处理器没有这个方法，使用备用方法
                ip_candidates = self._extract_ip_candidates_fallback(ip_addr)
            
            self.log_message(f"🔍 从 {ip_addr} 提取出 {len(ip_candidates)} 个IP候选")
            
            # 遍历所有工作表的VPC映射数据
            for sheet_name, subnet_map in smart_processor.vpc_data.items():
                for subnet, vpc_name in subnet_map.items():
                    for ip in ip_candidates[:5]:  # 只检查前5个IP以提高性能
                        if self._ip_in_subnet(ip, subnet):
                            self.log_message(f"✅ IP {ip} 匹配到VPC: {vpc_name} (工作表: {sheet_name}, 子网: {subnet})")
                            return sheet_name, vpc_name
            
            # 没有匹配到任何VPC
            self.log_message(f"⚠️ IP {ip_addr} 未匹配到任何VPC，使用默认VPC")
            return '默认业务系统', '默认VPC'
            
        except Exception as e:
            self.log_message(f"❌ 使用智能处理器IP匹配时出错: {e}")
            return '默认业务系统', '默认VPC'
    
    def _match_ip_to_vpc_direct(self, ip_addr: str) -> Tuple[str, str]:
        """直接使用VPC数据进行IP匹配"""
        try:
            # 处理IP范围格式，转换为单个IP进行匹配
            ip_candidates = self._extract_ip_candidates(ip_addr)
            self.log_message(f"🔍 从 {ip_addr} 提取出 {len(ip_candidates)} 个IP候选")
            
            # 遍历所有工作表的VPC映射数据
            for sheet_name, subnet_map in self.vpc_data.items():
                for subnet, vpc_name in subnet_map.items():
                    for ip in ip_candidates[:5]:  # 只检查前5个IP以提高性能
                        if self._ip_in_subnet(ip, subnet):
                            self.log_message(f"✅ IP {ip} 匹配到VPC: {vpc_name} (工作表: {sheet_name}, 子网: {subnet})")
                            return sheet_name, vpc_name
            
            # 没有匹配到任何VPC
            self.log_message(f"⚠️ IP {ip_addr} 未匹配到任何VPC，使用默认VPC")
            return '默认业务系统', '默认VPC'
            
        except Exception as e:
            self.log_message(f"❌ 直接IP匹配时出错: {e}")
            return '默认业务系统', '默认VPC'
    
    def _extract_ip_candidates(self, ip_addr_or_range: str) -> List[str]:
        """从IP地址或范围中提取候选IP地址"""
        try:
            candidates = []

            # 标准化分隔符
            ip_addr_or_range = ip_addr_or_range.replace(';', ',').replace('，', ',').replace('、', ',')
            
            # 如果是逗号分隔的多个IP范围，分别处理每个范围
            if ',' in ip_addr_or_range:
                ranges = ip_addr_or_range.split(',')
                for range_part in ranges:
                    range_part = range_part.strip()
                    if range_part:
                        # 对每个范围提取IP候选
                        range_candidates = self._extract_single_range_candidates(range_part)
                        candidates.extend(range_candidates)
            
            # 如果是单个IP范围
            else:
                candidates = self._extract_single_range_candidates(ip_addr_or_range)
            
            # 去重并返回
            return list(set(candidates))
            
        except Exception as e:
            self.log_message(f"❌ 提取IP候选时出错: {e}")
            return [ip_addr_or_range]
    
    def _extract_single_range_candidates(self, ip_range: str) -> List[str]:
        """从单个IP范围中提取候选IP地址"""
        try:
            candidates = []
            
            # 如果是IP范围，提取起始IP和结束IP
            if '-' in ip_range:
                parts = ip_range.split('-')
                if len(parts) == 2:
                    start_ip = parts[0].strip()
                    end_part = parts[1].strip()
                    
                    # 添加起始IP
                    candidates.append(start_ip)
                    
                    # 如果结束部分是数字，构造结束IP
                    if end_part.isdigit():
                        start_parts = start_ip.split('.')
                        if len(start_parts) == 4:
                            end_ip = f"{'.'.join(start_parts[:3])}.{end_part}"
                            candidates.append(end_ip)
            
            # 如果是单个IP，直接使用
            else:
                candidates.append(ip_range.strip())
            
            return candidates
            
        except Exception as e:
            self.log_message(f"❌ 提取单个范围IP候选时出错: {e}")
            return [ip_range]
    
    def match_ip_or_range_to_vpc(self, ip_addr_or_range: str) -> Tuple[str, str]:
        """将IP地址或IP范围匹配到VPC"""
        try:
            # 检查是否为IP范围
            if ',' in ip_addr_or_range or '-' in ip_addr_or_range:
                # 处理IP范围
                self.log_message(f"🔍 处理IP范围: {ip_addr_or_range}")
                
                # 解析IP范围
                ip_list = self.parse_ip_range(ip_addr_or_range)
                self.log_message(f"🔍 解析出 {len(ip_list)} 个IP地址")
                
                # 对每个IP进行VPC匹配，找到最匹配的VPC
                vpc_matches = {}
                for ip in ip_list[:20]:  # 检查前20个IP以提高匹配概率
                    try:
                        business_system, vpc = self.match_ip_to_vpc(ip)
                        self.log_message(f"🔍 IP {ip} -> VPC: {vpc}")
                        if vpc != '默认VPC':
                            if vpc not in vpc_matches:
                                vpc_matches[vpc] = {'count': 0, 'business_system': business_system}
                            vpc_matches[vpc]['count'] += 1
                    except Exception as e:
                        self.log_message(f"⚠️ IP {ip} 匹配失败: {e}")
                        continue
                
                # 选择匹配次数最多的VPC
                if vpc_matches:
                    best_vpc = max(vpc_matches.keys(), key=lambda k: vpc_matches[k]['count'])
                    best_business_system = vpc_matches[best_vpc]['business_system']
                    self.log_message(f"✅ IP范围匹配到VPC: {best_vpc} (匹配次数: {vpc_matches[best_vpc]['count']})")
                    return best_business_system, best_vpc
                else:
                    self.log_message(f"⚠️ IP范围 {ip_addr_or_range} 无法匹配到任何VPC，使用默认VPC")
                    return '默认业务系统', '默认VPC'
            else:
                # 单个IP地址
                return self.match_ip_to_vpc(ip_addr_or_range)
                
        except Exception as e:
            self.log_message(f"❌ IP范围匹配时出错: {e}")
            return '默认业务系统', '默认VPC'
    
    def ip_in_subnet(self, ip_addr: str, subnet: str) -> bool:
        """检查IP是否在子网内"""
        try:
            # 处理CIDR格式
            if '/' in subnet:
                network = ipaddress.ip_network(subnet, strict=False)
                ip = ipaddress.ip_address(ip_addr)
                return ip in network
            
            # 处理单个IP地址
            else:
                return ip_addr == subnet
                
        except Exception:
            return False
    
    def find_business_system(self, record: Dict, primary_ip_field: str = None) -> Tuple[str, str]:
        """根据IP地址查找业务系统和VPC名称"""
        try:
            # 确保VPC映射数据已加载（检查vpc_mapping或vpc_data）
            vpc_loaded = (hasattr(self.smart_processor, 'vpc_mapping') and self.smart_processor.vpc_mapping) or \
                       (hasattr(self.smart_processor, 'vpc_data') and self.smart_processor.vpc_data)
            if not vpc_loaded:
                self.log_message("⚠️ VPC映射数据未加载，使用默认VPC")
                return '默认业务系统', '默认VPC'
            
            # 使用智能处理器的匹配逻辑
            dst_addr = record.get('dst_addr', '')
            src_addr = record.get('src_addr', '')
            src_nat = record.get('src_nat', '')
            dst_nat = record.get('dst_nat', '')
            
            # 如果指定了主要IP字段，优先使用该字段
            if primary_ip_field in ('src_addr', 'src_nat'):
                ip_addresses = [src_nat, src_addr, dst_nat, dst_addr]
            elif primary_ip_field in ('dst_addr', 'dst_nat'):
                ip_addresses = [dst_nat, dst_addr, src_nat, src_addr]
            else:
                ip_addresses = [dst_nat, dst_addr, src_nat, src_addr]
            
            # 使用智能处理器进行匹配
            for ip_addr in ip_addresses:
                if ip_addr:
                    business_system, vpc_name = self.smart_processor.match_ip_to_vpc(ip_addr)
                    if business_system and business_system != '默认业务系统':
                        self.log_message(f"✅ IP {ip_addr} 匹配到业务系统: {business_system}, VPC: {vpc_name}")
                        return business_system, vpc_name
            
            # 如果IP地址匹配失败，检查文件中是否已有VPC信息
            current_row = getattr(self, 'current_processing_row', 4)
            if hasattr(self, 'current_sheet'):
                # 检查源地址VPC（第4列）
                if primary_ip_field == 'src_addr' or not primary_ip_field:
                    src_vpc = self.current_sheet.cell(row=current_row, column=4).value
                    if src_vpc and str(src_vpc).strip():
                        vpc_name = str(src_vpc).strip()
                        # 清理VPC名称，移除(VPC)后缀
                        if vpc_name.endswith('(VPC)'):
                            vpc_name = vpc_name[:-5].strip()
                        self.log_message(f"✅ 使用文件中的源VPC: {vpc_name}")
                        return '苏研', vpc_name  # 假设是苏研业务系统
                
                # 检查目的地址VPC（第8列）
                if primary_ip_field == 'dst_addr' or not primary_ip_field:
                    # 优先检查第8列（vpc_cidr字段），因为这里可能有实际的VPC数据
                    dst_vpc = self.current_sheet.cell(row=current_row, column=8).value
                    if dst_vpc and str(dst_vpc).strip():
                        vpc_name = str(dst_vpc).strip()
                        # 清理VPC名称，移除(VPC)后缀和前缀
                        if vpc_name.endswith('(VPC)'):
                            vpc_name = vpc_name[:-5].strip()
                        # 处理特殊前缀，如"M域："
                        if '：' in vpc_name:
                            vpc_name = vpc_name.split('：')[-1].strip()
                        self.log_message(f"✅ 使用文件中的目的VPC (vpc_cidr): {vpc_name}")
                        return '苏研', vpc_name  # 假设是苏研业务系统
                    
                    # 如果第8列也没有，检查第4列
                    dst_vpc_alt = self.current_sheet.cell(row=current_row, column=4).value
                    if dst_vpc_alt and str(dst_vpc_alt).strip():
                        vpc_name = str(dst_vpc_alt).strip()
                        # 清理VPC名称，移除(VPC)后缀
                        if vpc_name.endswith('(VPC)'):
                            vpc_name = vpc_name[:-5].strip()
                        self.log_message(f"✅ 使用文件中的目的VPC (vpc_name): {vpc_name}")
                        return '苏研', vpc_name  # 假设是苏研业务系统
            
            return '默认业务系统', '默认VPC'
            
        except Exception as e:
            self.log_message(f"❌ 查找业务系统时出错: {e}")
            return '默认业务系统', '默认VPC'
    
    def group_ips_by_vpc(self, ip_str: str, primary_ip_field: str) -> Dict[str, str]:
        """按VPC分组IP地址"""
        if not ip_str:
            return {}
        
        import re
        # 提取所有IP地址
        # Extract all IP addresses including CIDR notation
        # Pattern matches: 10.188.58.32 or 10.188.58.32/27
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b'
        ips = re.findall(ip_pattern, str(ip_str))
        
        # 按VPC分组
        vpc_groups = {}
        for ip in ips:
            # 为每个IP创建临时记录来匹配VPC
            temp_record = {primary_ip_field: ip}
            biz_system, vpc_name = self.find_business_system(temp_record, primary_ip_field=primary_ip_field)
            
            # 使用VPC名称作为分组键
            vpc_key = vpc_name or '默认VPC'
            if vpc_key not in vpc_groups:
                vpc_groups[vpc_key] = {
                    'vpc_name': vpc_key,
                    'business_system': biz_system or '默认业务系统',
                    'ips': []
                }
            vpc_groups[vpc_key]['ips'].append(ip)
        
        # 转换为VPC->IP字符串的映射
        result = {}
        for vpc_key, group_data in vpc_groups.items():
            ip_list = ','.join(group_data['ips'])
            result[vpc_key] = {
                'ips': ip_list,
                'vpc_name': group_data['vpc_name'],
                'business_system': group_data['business_system']
            }
            self.log_message(f"✅ VPC分组: {vpc_key} -> {ip_list}")
        
        return result

class PolicyProcessorGUI:
    def find_business_system(self, record: Dict, primary_ip_field: str = None) -> Tuple[str, str]:
        """根据IP地址查找业务系统和VPC名称"""
        try:
            # 确保VPC映射数据已加载（检查vpc_mapping或vpc_data）
            vpc_loaded = (hasattr(self.smart_processor, 'vpc_mapping') and self.smart_processor.vpc_mapping) or \
                       (hasattr(self.smart_processor, 'vpc_data') and self.smart_processor.vpc_data)
            if not vpc_loaded:
                self.log_message("⚠️ VPC映射数据未加载，使用默认VPC")
                return '默认业务系统', '默认VPC'
            
            # 使用智能处理器的匹配逻辑
            dst_addr = record.get('dst_addr', '')
            src_addr = record.get('src_addr', '')
            src_nat = record.get('src_nat', '')
            dst_nat = record.get('dst_nat', '')
            
            # 如果指定了主要IP字段，优先使用该字段
            if primary_ip_field in ('src_addr', 'src_nat'):
                ip_addresses = [src_nat, src_addr, dst_nat, dst_addr]
            elif primary_ip_field in ('dst_addr', 'dst_nat'):
                ip_addresses = [dst_nat, dst_addr, src_nat, src_addr]
            else:
                ip_addresses = [dst_nat, dst_addr, src_nat, src_addr]
            
            # 使用智能处理器进行匹配
            for ip_addr in ip_addresses:
                if ip_addr:
                    business_system, vpc_name = self.smart_processor.match_ip_to_vpc(ip_addr)
                    if business_system and business_system != '默认业务系统':
                        self.log_message(f"✅ IP {ip_addr} 匹配到业务系统: {business_system}, VPC: {vpc_name}")
                        return business_system, vpc_name
            
            # 如果IP地址匹配失败，检查文件中是否已有VPC信息
            current_row = getattr(self, 'current_processing_row', 4)
            if hasattr(self, 'current_sheet'):
                # 检查源地址VPC（第4列）
                if primary_ip_field == 'src_addr' or not primary_ip_field:
                    src_vpc = self.current_sheet.cell(row=current_row, column=4).value
                    if src_vpc and str(src_vpc).strip():
                        vpc_name = str(src_vpc).strip()
                        # 清理VPC名称，移除(VPC)后缀
                        if vpc_name.endswith('(VPC)'):
                            vpc_name = vpc_name[:-5].strip()
                        self.log_message(f"✅ 使用文件中的源VPC: {vpc_name}")
                        return '苏研', vpc_name  # 假设是苏研业务系统
                
                # 检查目的地址VPC（第8列）
                if primary_ip_field == 'dst_addr' or not primary_ip_field:
                    # 优先检查第8列（vpc_cidr字段），因为这里可能有实际的VPC数据
                    dst_vpc = self.current_sheet.cell(row=current_row, column=8).value
                    if dst_vpc and str(dst_vpc).strip():
                        vpc_name = str(dst_vpc).strip()
                        # 清理VPC名称，移除(VPC)后缀和前缀
                        if vpc_name.endswith('(VPC)'):
                            vpc_name = vpc_name[:-5].strip()
                        # 处理特殊前缀，如"M域："
                        if '：' in vpc_name:
                            vpc_name = vpc_name.split('：')[-1].strip()
                        self.log_message(f"✅ 使用文件中的目的VPC (vpc_cidr): {vpc_name}")
                        return '苏研', vpc_name  # 假设是苏研业务系统
                    
                    # 如果第8列也没有，检查第4列
                    dst_vpc_alt = self.current_sheet.cell(row=current_row, column=4).value
                    if dst_vpc_alt and str(dst_vpc_alt).strip():
                        vpc_name = str(dst_vpc_alt).strip()
                        # 清理VPC名称，移除(VPC)后缀
                        if vpc_name.endswith('(VPC)'):
                            vpc_name = vpc_name[:-5].strip()
                        self.log_message(f"✅ 使用文件中的目的VPC (vpc_name): {vpc_name}")
                        return '苏研', vpc_name  # 假设是苏研业务系统
            
            return '默认业务系统', '默认VPC'
            
        except Exception as e:
            self.log_message(f"❌ 查找业务系统时出错: {e}")
            return '默认业务系统', '默认VPC'
    
    def group_ips_by_vpc(self, ip_str: str, primary_ip_field: str) -> Dict[str, str]:
        """按VPC分组IP地址"""
        if not ip_str:
            return {}
        
        import re
        # 提取所有IP地址
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ips = re.findall(ip_pattern, str(ip_str))
        
        # 按VPC分组
        vpc_groups = {}
        for ip in ips:
            # 为每个IP创建临时记录来匹配VPC
            temp_record = {primary_ip_field: ip}
            biz_system, vpc_name = self.find_business_system(temp_record, primary_ip_field=primary_ip_field)
            
            # 使用VPC名称作为分组键
            vpc_key = vpc_name or '默认VPC'
            if vpc_key not in vpc_groups:
                vpc_groups[vpc_key] = {
                    'vpc_name': vpc_key,
                    'business_system': biz_system or '默认业务系统',
                    'ips': []
                }
            vpc_groups[vpc_key]['ips'].append(ip)
        
        # 转换为VPC->IP字符串的映射
        result = {}
        for vpc_key, group_data in vpc_groups.items():
            ip_list = ','.join(group_data['ips'])
            result[vpc_key] = {
                'ips': ip_list,
                'vpc_name': group_data['vpc_name'],
                'business_system': group_data['business_system']
            }
            self.log_message(f"✅ VPC分组: {vpc_key} -> {ip_list}")
        
        return result
    
    def __init__(self):
        # 获取项目根目录
        self.project_root = get_project_root()
        
        self.root = tk.Tk()
        self.root.title(f"网络策略单批量处理工具 v{get_version()}")
        self.root.geometry("800x600")
        
        # 配置相关
        self.config_path = get_resource_path("config.yaml")
        self.config = {}
        
        # 处理器
        self.processor = PolicyProcessor(gui_callback=self.log_message)
        
        # 初始化思特奇全局计数器和VPC计数器（在程序运行期间保持递增）
        self.sitech_global_counter = 0
        self.vpc_counters = {}
        
        # 文件列表
        self.selected_files = []
        
        # 处理状态
        self.processing = False
        
        # 设置界面
        self.setup_ui()
        
        # 加载配置
        self.load_config()
    
    def setup_ui(self):
        """设置用户界面"""
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # 配置区域
        config_frame = ttk.LabelFrame(main_frame, text="配置", padding="10")
        config_frame.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        ttk.Label(config_frame, text="VPC映射表:").grid(row=0, column=0, sticky=tk.W)
        self.vpc_mapping_var = tk.StringVar()
        ttk.Entry(config_frame, textvariable=self.vpc_mapping_var, width=50).grid(row=0, column=1, sticky=(tk.W, tk.E), padx=(5, 5))
        ttk.Button(config_frame, text="浏览", command=self.browse_vpc_mapping).grid(row=0, column=2)
        
        # 文件选择区域
        file_frame = ttk.LabelFrame(main_frame, text="策略单文件", padding="10")
        file_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        
        ttk.Label(file_frame, text="选择Excel文件:").grid(row=0, column=0, sticky=tk.W)
        ttk.Button(file_frame, text="选择文件", command=self.browse_files).grid(row=0, column=1, padx=(5, 0))
        ttk.Button(file_frame, text="选择文件夹", command=self.browse_folder).grid(row=0, column=2, padx=(5, 0))
        
        # 文件列表
        list_frame = ttk.Frame(file_frame)
        list_frame.grid(row=1, column=0, columnspan=3, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(10, 0))
        
        scrollbar = ttk.Scrollbar(list_frame)
        scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        self.file_listbox = tk.Listbox(list_frame, yscrollcommand=scrollbar.set, height=10)
        self.file_listbox.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        scrollbar.config(command=self.file_listbox.yview)
        
        # 处理按钮
        button_frame = ttk.Frame(main_frame)
        button_frame.grid(row=2, column=0, columnspan=2, pady=(10, 0))
        
        self.process_button = ttk.Button(button_frame, text="开始处理", command=self.start_processing)
        self.process_button.grid(row=0, column=0, padx=(0, 5))
        
        self.clear_button = ttk.Button(button_frame, text="清空文件列表", command=self.clear_files)
        self.clear_button.grid(row=0, column=1, padx=(5, 0))
        
        # 进度条
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(main_frame, variable=self.progress_var, maximum=100)
        self.progress_bar.grid(row=3, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(10, 0))
        
        # 日志区域
        log_frame = ttk.LabelFrame(main_frame, text="处理日志", padding="10")
        log_frame.grid(row=4, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(10, 0))
        
        log_scrollbar = ttk.Scrollbar(log_frame)
        log_scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        self.log_text = tk.Text(log_frame, height=10, yscrollcommand=log_scrollbar.set)
        self.log_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        log_scrollbar.config(command=self.log_text.yview)
        
        # 配置权重
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(1, weight=1)
        main_frame.rowconfigure(4, weight=1)
        file_frame.columnconfigure(0, weight=1)
        file_frame.rowconfigure(1, weight=1)
        list_frame.columnconfigure(0, weight=1)
        list_frame.rowconfigure(0, weight=1)
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
    
    def load_config(self):
        """加载配置文件"""
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, 'r', encoding='utf-8') as f:
                    self.config = yaml.safe_load(f)
                self.log_message("配置文件加载成功")
            else:
                self.create_default_config()
                self.log_message("使用默认配置")
        except Exception as e:
            self.log_message(f"配置文件加载失败: {e}")
            self.create_default_config()
    
    def create_default_config(self):
        """创建默认配置"""
        self.config = self.processor.load_default_config()
        
        # 设置默认VPC映射文件路径
        default_vpc_file = get_vpc_mapping_path()
        if os.path.exists(default_vpc_file):
            self.vpc_mapping_var.set(default_vpc_file)
        else:
            # 尝试使用templates目录中的文件
            templates_vpc_file = os.path.join(get_templates_path(), "网段与名称映射表.xlsx")
            if os.path.exists(templates_vpc_file):
                self.vpc_mapping_var.set(templates_vpc_file)
    
    def browse_vpc_mapping(self):
        """浏览VPC映射文件"""
        file_path = filedialog.askopenfilename(
            title="选择VPC映射文件",
            filetypes=[("Excel文件", "*.xlsx"), ("所有文件", "*.*")]
        )
        if file_path:
            self.vpc_mapping_var.set(file_path)
    
    def browse_files(self):
        """浏览选择文件"""
        file_paths = filedialog.askopenfilenames(
            title="选择策略单文件",
            filetypes=[("Excel文件", "*.xlsx"), ("所有文件", "*.*")]
        )
        if file_paths:
            for file_path in file_paths:
                if file_path not in self.selected_files:
                    self.selected_files.append(file_path)
                    self.file_listbox.insert(tk.END, os.path.basename(file_path))
    
    def browse_folder(self):
        """浏览选择文件夹"""
        folder_path = filedialog.askdirectory(title="选择包含策略单的文件夹")
        if folder_path:
            for file_name in os.listdir(folder_path):
                if file_name.endswith('.xlsx'):
                    file_path = os.path.join(folder_path, file_name)
                    if file_path not in self.selected_files:
                        self.selected_files.append(file_path)
                        self.file_listbox.insert(tk.END, file_name)
    
    def clear_files(self):
        """清空文件列表"""
        self.selected_files.clear()
        self.file_listbox.delete(0, tk.END)
    
    def log_message(self, message):
        """添加日志消息"""
        import datetime
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_text.insert(tk.END, f"[{timestamp}] {message}\n")
        self.log_text.see(tk.END)
        self.root.update_idletasks()
    
    def start_processing(self):
        """开始处理文件"""
        if self.processing:
            return
        
        if not self.selected_files:
            messagebox.showwarning("警告", "请先选择要处理的文件")
            return
        
        # 更新VPC映射配置
        vpc_mapping_path = self.vpc_mapping_var.get().strip()
        if vpc_mapping_path and os.path.exists(vpc_mapping_path):
            self.config['vpc_mapping'] = {
                'file': vpc_mapping_path
            }
            self.log_message(f"✅ 设置VPC映射文件: {vpc_mapping_path}")
        else:
            # 如果没有设置VPC映射文件，尝试使用默认的网段与名称映射表
            default_vpc_file = get_vpc_mapping_path()
            if os.path.exists(default_vpc_file):
                self.config['vpc_mapping'] = {
                    'file': default_vpc_file
                }
                self.log_message(f"✅ 使用默认VPC映射文件: {default_vpc_file}")
            else:
                self.log_message("⚠️ 未找到VPC映射文件，将使用默认业务系统")
        
        # 更新处理器配置
        self.processor.config = self.config
        self.log_message(f"📋 处理器配置更新，模板数量: {len(self.config.get('templates', {}))}")
        
        # 启动处理线程
        self.processing = True
        self.process_button.config(state='disabled')
        self.progress_var.set(0)
        
        # 不重置计数器，让其在程序运行期间持续叠加
        # 苏研相同VPC继续叠加，思特奇全局继续叠加
        
        thread = threading.Thread(target=self.process_files_thread, args=(self.selected_files.copy(),))
        thread.daemon = True
        thread.start()
    
    def process_files_thread(self, file_choices):
        """在后台线程中处理文件"""
        try:
            # 确保处理器使用最新配置
            self.processor.config = self.config
            
            # 加载智能处理器的VPC映射
            vpc_mapping_file = self.config.get('vpc_mapping', {}).get('file')
            if vpc_mapping_file and os.path.exists(vpc_mapping_file):
                self.processor.smart_processor.load_vpc_mapping(vpc_mapping_file)
                self.log_message(f"✅ 智能处理器VPC映射加载完成: {vpc_mapping_file}")
                # 重新加载主处理器的VPC映射
                self.processor.vpc_data = self.processor.load_vpc_mapping(vpc_mapping_file)
                self.processor._vpc_mapping_loaded = True
                self.log_message(f"✅ 主处理器VPC映射重新加载完成: {vpc_mapping_file}")
            
            total_files = len(file_choices)
            processed = 0
            
            # 累积所有文件的处理结果
            all_results = {}
            total_records = 0
            
            for file_path in file_choices:
                try:
                    self.log_message(f"🔄 正在处理: {os.path.basename(file_path)}")
                    
                    # 处理文件
                    result = self.processor.process_file(file_path)
                    
                    if result:
                        file_records = sum(len(records) for records in result.values())
                        self.log_message(f"✅ 文件 {os.path.basename(file_path)} 处理成功，生成 {file_records} 条记录")
                        
                        # 累积结果到总结果中
                        for biz_system, records in result.items():
                            if biz_system not in all_results:
                                all_results[biz_system] = []
                            all_results[biz_system].extend(records)
                            total_records += len(records)
                        
                        self.log_message(f"📊 累积统计: 当前总计 {total_records} 条记录，业务系统: {list(all_results.keys())}")
                    else:
                        self.log_message(f"⚠️ 文件 {os.path.basename(file_path)} 处理失败或无数据")
                    
                    processed += 1
                    progress = (processed / total_files) * 100
                    # 使用after方法在主线程中更新进度条
                    self.root.after(0, lambda p=progress: self.progress_var.set(p))
                    
                except Exception as e:
                    self.log_message(f"❌ 处理文件 {os.path.basename(file_path)} 时出错: {e}")
            
            # 所有文件处理完成后，统一写入模板
            if all_results:
                self.log_message(f"🎯 开始写入模板，总计 {total_records} 条记录")
                self.write_to_templates(all_results, "批量处理")
            else:
                self.log_message("⚠️ 没有处理到任何数据，跳过模板生成")
            
            self.log_message("🎉 所有文件处理完成")
            
        except Exception as e:
            self.log_message(f"❌ 处理过程中发生错误: {e}")
            import traceback
            traceback.print_exc()
        finally:
            self.processing = False
            # 使用after方法在主线程中更新GUI
            self.root.after(0, self.reset_processing_ui)
    
    def reset_processing_ui(self):
        """重置处理UI状态（在主线程中执行）"""
        try:
            self.process_button.config(state='normal')
            self.progress_var.set(0)
        except Exception as e:
            self.log_message(f"❌ 重置UI状态时出错: {e}")
    
    def write_to_templates(self, result: Dict[str, List[Dict]], source_file_path: str):
        """将处理结果写入模板文件
        
        重构逻辑：先对所有记录做VPC拆分/合并处理，再按最终business_system分模板，
        避免VPC拆分后业务系统归属变更导致记录进错模板
        """
        try:
            self.log_message(f"🔄 开始写入模板，来源: {source_file_path}")
            
            # 创建输出目录
            output_dir = get_output_path()
            os.makedirs(output_dir, exist_ok=True)
            
            # 获取模板配置
            templates = self.config.get('templates', {})
            self.log_message(f"📋 可用模板配置: {list(templates.keys())}")
            
            # 合并所有业务系统的记录到统一列表
            all_records = []
            for biz_system, records in result.items():
                if not records:
                    continue
                self.log_message(f"  {biz_system}: {len(records)} 条记录")
                all_records.extend(records)
            
            if not all_records:
                self.log_message("⚠️ 没有记录可写入")
                return
            
            self.log_message(f"📊 合并后总计 {len(all_records)} 条记录")
            
            # 统一处理：去重 -> VPC拆分 -> 相似合并 -> 按最终business_system分组
            import datetime
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            
            # 去重
            seen = set()
            deduped = []
            for record in all_records:
                key = (
                    record.get('src_addr', ''),
                    record.get('dst_addr', ''),
                    record.get('dst_port', ''),
                    record.get('protocol', ''),
                    record.get('vpc_name', ''),
                )
                if key not in seen:
                    seen.add(key)
                    deduped.append(record)
            self.log_message(f"✅ 去重: {len(all_records)} -> {len(deduped)} 条")
            
            # VPC拆分
            grouped = self.group_records_by_vpc(deduped)
            self.log_message(f"✅ VPC分组拆分: {len(deduped)} -> {len(grouped)} 条")
            
            # 相似合并
            merged = self.merge_similar_records(grouped)
            self.log_message(f"✅ 相似记录合并: {len(grouped)} -> {len(merged)} 条")
            
            # 生成规则名称
            merged = self.processor.generate_final_rule_names(merged)
            self.log_message(f"✅ 生成 {len(merged)} 条记录名称")
            
            # 按最终business_system分组
            biz_groups = {}
            for record in merged:
                biz_system = record.get('business_system', '默认业务系统')
                if biz_system not in biz_groups:
                    biz_groups[biz_system] = []
                biz_groups[biz_system].append(record)
            
            self.log_message(f"📊 最终业务系统分组: {list(biz_groups.keys())}")
            for biz_system, recs in biz_groups.items():
                self.log_message(f"  {biz_system}: {len(recs)} 条记录")
            
            # 每个业务系统写入对应模板
            for biz_system, recs in biz_groups.items():
                if not recs:
                    continue
                
                # 匹配模板
                template_path = None
                for system_name, template_file in templates.items():
                    if system_name in biz_system or biz_system in system_name:
                        template_path = os.path.join(self.project_root, template_file)
                        break
                
                if not template_path:
                    self.log_message(f"⚠️ 业务系统 '{biz_system}' 无匹配模板，跳过 {len(recs)} 条")
                    continue
                
                if not os.path.exists(template_path):
                    self.log_message(f"⚠️ 模板不存在: {template_path}")
                    continue
                
                # 生成输出文件
                template_name = os.path.basename(template_path)
                template_base, template_ext = os.path.splitext(template_name)
                if '苏研' in template_name:
                    output_file = os.path.join(output_dir, f"苏研模板_{timestamp}{template_ext}")
                elif '思特奇' in template_name:
                    output_file = os.path.join(output_dir, f"思特奇模板_{timestamp}{template_ext}")
                else:
                    output_file = os.path.join(output_dir, f"{template_base}_{timestamp}{template_ext}")
                
                import shutil
                shutil.copy2(template_path, output_file)
                self.log_message(f"📝 写入 {biz_system} 模板: {output_file}")
                self.write_to_xlsx_template(output_file, recs)
                self.log_message(f"✅ 已生成: {output_file}")
                
            self.log_message(f"🎉 模板生成完成")
            
        except Exception as e:
            self.log_message(f"❌ 写入模板文件时出错: {e}")
            import traceback
            traceback.print_exc()
    
    def write_data_to_template(self, template_file: str, records: List[Dict]):
        """将数据写入模板文件（直接覆盖）"""
        try:
            self.log_message(f"🔄 开始写入模板: {template_file}")
            self.log_message(f"📊 要写入的记录数: {len(records)}")

            if not records:
                self.log_message("⚠️ 没有记录可写入")
                return

            # 去重：按(src_addr, dst_addr, dst_port, protocol)去重
            seen = set()
            deduped_records = []
            for record in records:
                key = (
                    record.get('src_addr', ''),
                    record.get('dst_addr', ''),
                    record.get('dst_port', ''),
                    record.get('protocol', ''),
                    record.get('vpc_name', ''),
                )
                if key not in seen:
                    seen.add(key)
                    deduped_records.append(record)

            if len(deduped_records) < len(records):
                self.log_message(f"✅ 去重完成: {len(records)} -> {len(deduped_records)} 条记录")

            # 最终阶段：批量生成规则名称
            deduped_records = self.processor.generate_final_rule_names(deduped_records)
            self.log_message(f"✅ 已生成 {len(deduped_records)} 条记录的名称")

            # 显示前几条记录的信息
            for i, record in enumerate(deduped_records[:3]):
                self.log_message(f"🔍 记录{i+1}: biz_system={record.get('business_system', '')}, name={record.get('name', '')}, src={record.get('src_addr', '')}, dst={record.get('dst_addr', '')}")

            # 按VPC拆分和分组记录
            self.log_message("🔄 开始按VPC拆分和分组记录...")
            grouped_records = self.group_records_by_vpc(deduped_records)
            self.log_message(f"✅ 按VPC分组完成，共 {len(grouped_records)} 个VPC组")

            # VPC分组后重新生成规则名称（因为拆分会产生新记录）
            grouped_records = self.processor.generate_final_rule_names(grouped_records)
            self.log_message(f"✅ VPC分组后重新生成 {len(grouped_records)} 条记录的名称")

            # 合并相同VPC、描述、协议、目的地址的记录
            grouped_records = self.merge_similar_records(grouped_records)
            self.log_message(f"✅ 相似记录合并后 {len(grouped_records)} 条记录")

            # 合并后重新生成规则名称（确保名称不重复）
            grouped_records = self.processor.generate_final_rule_names(grouped_records)
            self.log_message(f"✅ 合并后重新生成 {len(grouped_records)} 条记录的名称")

            # All templates are now XLSX, use XLSX method directly
            self.write_to_xlsx_template(template_file, grouped_records)

        except Exception as e:
            self.log_message(f"❌ 写入数据到模板时出错: {e}")
            import traceback
            traceback.print_exc()
    
    def group_records_by_vpc(self, records: List[Dict]) -> List[Dict]:
        """按VPC拆分和分组记录
        
        基于本端标记的VPC匹配逻辑：
        1. 先合并具有相同源地址和目的地址的记录
        2. 根据标黄情况决定本端：
           - 单向标黄：标黄端为本端
           - 双向标黄：分别以源地址和目的地址作为本端生成记录
        3. 按本端子网匹配VPC并填充VPC名称
        """
        try:
            # 先按标黄端分组记录，避免合并不同标黄端的记录
            grouped_by_highlight = self.group_records_by_highlight(records)
            self.log_message(f"🔄 按标黄端分组，原记录数: {len(records)}, 分组后: {len(grouped_by_highlight)}")
            
            final_records = []
            
            for key, record_group in grouped_by_highlight.items():
                # 获取源地址和目的地址（使用组内第一条记录的数据）
                src_addr = record_group[0].get('src_addr', '')
                dst_addr = record_group[0].get('dst_addr', '')
                highlighted_sides = [record.get('highlighted_side', '') for record in record_group]
                highlighted_sides = [side for side in highlighted_sides if side]  # 过滤空值
                
                self.log_message(f"🔍 处理记录组: src={src_addr}, dst={dst_addr}, 标黄端: {highlighted_sides}")
                
                # 根据标黄情况决定本端并生成记录
                # 收集组内不同协议/端口的记录变体
                distinct_variants = {}
                for rec in record_group:
                    variant_key = (rec.get('protocol', ''), rec.get('dst_port', ''), rec.get('src_port', ''))
                    if variant_key not in distinct_variants:
                        distinct_variants[variant_key] = rec
                
                if len(highlighted_sides) >= 2 and 'src_addr' in highlighted_sides and 'dst_addr' in highlighted_sides:
                    # 双向标黄：分别以源地址和目的地址作为本端
                    self.log_message(f"🔄 双向标黄，分别处理源地址和目的地址 (变体数:{len(distinct_variants)})")
                    
                    for variant_rec in distinct_variants.values():
                        src_records = self.process_local_end_records(variant_rec, 'src_addr', src_addr, dst_addr)
                        final_records.extend(src_records)
                        dst_records = self.process_local_end_records(variant_rec, 'dst_addr', dst_addr, src_addr)
                        final_records.extend(dst_records)
                        
                elif 'src_addr' in highlighted_sides:
                    self.log_message(f"🔄 源地址标黄，以源地址为本端 (变体数:{len(distinct_variants)})")
                    for variant_rec in distinct_variants.values():
                        src_records = self.process_local_end_records(variant_rec, 'src_addr', src_addr, dst_addr)
                        final_records.extend(src_records)
                        
                elif 'dst_addr' in highlighted_sides:
                    self.log_message(f"🔄 目的地址标黄，以目的地址为本端 (变体数:{len(distinct_variants)})")
                    for variant_rec in distinct_variants.values():
                        dst_records = self.process_local_end_records(variant_rec, 'dst_addr', dst_addr, src_addr)
                        final_records.extend(dst_records)
                    
                else:
                    # 无标黄：保持组内所有记录（含ICMP拆分产生的额外记录）
                    self.log_message(f"🔄 无标黄，保持所有原记录 (组内{len(record_group)}条)")
                    for rec in record_group:
                        final_records.append(rec.copy())
            
            self.log_message(f"✅ 按VPC拆分完成，原记录数: {len(records)}, 拆分后记录数: {len(final_records)}")

            # 显示拆分后的记录信息
            for i, record in enumerate(final_records[:10]):
                split_reason = record.get('split_reason', '原记录')
                self.log_message(f"🔍 拆分后记录{i+1}: VPC={record.get('vpc_name', '')}, src={record.get('src_addr', '')}, dst={record.get('dst_addr', '')}, 原因={split_reason}")

            return final_records
            
        except Exception as e:
            self.log_message(f"❌ 按VPC拆分记录时出错: {e}")
            import traceback
            traceback.print_exc()
            return records  # 出错时返回原记录
    
    def group_records_by_highlight(self, records: List[Dict]) -> Dict[str, List[Dict]]:
        """按标黄端分组记录
        
        将具有相同源地址、目的地址和标黄端的记录分组在一起
        """
        try:
            grouped = {}
            
            for record in records:
                # 使用源地址、目的地址和标黄端作为分组键
                src_addr = record.get('src_addr', '')
                dst_addr = record.get('dst_addr', '')
                highlighted_side = record.get('highlighted_side', '')
                
                key = f"{src_addr} -> {dst_addr} ({highlighted_side})"
                
                if key not in grouped:
                    grouped[key] = []
                grouped[key].append(record)
            
            # 合并具有相同源地址和目的地址但不同标黄端的组
            merged_groups = {}
            for key, record_list in grouped.items():
                # 提取基础键（不包含标黄端）
                if '(' in key and ')' in key:
                    base_key = key.split('(')[0].strip() + key.split(')')[1]
                else:
                    base_key = key
                
                if base_key not in merged_groups:
                    merged_groups[base_key] = []
                merged_groups[base_key].extend(record_list)
            
            self.log_message(f"✅ 按标黄端分组完成，分组数: {len(merged_groups)}")
            return merged_groups
            
        except Exception as e:
            self.log_message(f"❌ 按标黄端分组时出错: {e}")
            # 出错时返回单个组
            return {"default": records}
    
    def process_local_end_records(self, record: Dict, local_end: str, local_addr: str, remote_addr: str) -> List[Dict]:
        """处理本端记录，按本端子网匹配VPC后按VPC分组
        
        Args:
            record: 原始记录
            local_end: 本端类型 ('src_addr' 或 'dst_addr')
            local_addr: 本端地址
            remote_addr: 对端地址
        """
        try:
            local_ranges = self.parse_ip_ranges(local_addr)
            self.log_message(f"🔍 本端({local_end})地址范围: {local_ranges}")

            # 按VPC分组IP
            vpc_groups = {}
            for local_range in local_ranges:
                business_system, vpc_name = self.match_ip_to_vpc_by_subnet(local_range)
                if vpc_name not in vpc_groups:
                    vpc_groups[vpc_name] = {
                        'business_system': business_system,
                        'ips': [],
                    }
                vpc_groups[vpc_name]['ips'].append(local_range)

            # 每个VPC组生成一条记录
            records = []
            for vpc_name, group in vpc_groups.items():
                new_record = record.copy()
                merged_local_ips = ','.join(group['ips'])
                new_record['business_system'] = group['business_system']
                new_record['vpc_name'] = vpc_name

                # 重新匹配防火墙名称（VPC已变更，防火墙可能不同）
                if '思特奇' in group['business_system']:
                    fw = self.processor.smart_processor.get_firewall_name(merged_local_ips)
                    if not fw:
                        fw = self.processor.smart_processor.get_firewall_name(remote_addr)
                    if fw:
                        new_record['firewall_name'] = fw
                        self.log_message(f"🔥 VPC分组更新防火墙: {fw}")

                if local_end == 'src_addr':
                    new_record['src_addr'] = merged_local_ips
                    new_record['dst_addr'] = remote_addr
                else:
                    new_record['src_addr'] = remote_addr
                    new_record['dst_addr'] = merged_local_ips

                new_record['split_reason'] = f"本端({local_end})VPC记录: {merged_local_ips} -> VPC: {vpc_name}"
                self.log_message(f"✅ VPC分组生成记录: VPC={vpc_name}, 本端={len(group['ips'])}个IP")
                records.append(new_record)

            return records
            
            return records
            
        except Exception as e:
            self.log_message(f"❌ 处理本端记录时出错: {e}")
            return [record.copy()]
    
    def _ip_in_subnet(self, ip: str, subnet: str) -> bool:
        """检查IP或CIDR是否在子网范围内"""
        try:
            import ipaddress
            # 检查输入是否是CIDR格式
            if '/' in ip:
                # 输入是CIDR，转换为网络进行检查
                input_network = ipaddress.IPv4Network(ip, strict=False)
                subnet_addr = ipaddress.IPv4Network(subnet, strict=False)
                # 检查两个网络是否有交集（任一包含或完全包含）
                return input_network.subnet_of(subnet_addr) or subnet_addr.subnet_of(input_network)
            else:
                # 输入是单个IP
                ip_addr = ipaddress.IPv4Address(ip)
                subnet_addr = ipaddress.IPv4Network(subnet, strict=False)
                return ip_addr in subnet_addr
        except Exception:
            return False
    
    def match_ip_to_vpc_by_subnet(self, ip_addr_or_range: str) -> Tuple[str, str]:
        """按子网匹配IP到VPC，支持IP范围"""
        try:
            # 直接使用主处理器的VPC数据
            if hasattr(self, 'processor') and self.processor:
                self.log_message(f"🔍 检查主处理器状态: processor={self.processor is not None}")
                
                # 获取VPC数据
                if not hasattr(self.processor, '_vpc_mapping_loaded') or not self.processor._vpc_mapping_loaded:
                    self.log_message("🔍 VPC映射未加载，正在加载...")
                    self.processor.ensure_vpc_mapping_loaded()
                else:
                    self.log_message("🔍 VPC映射已加载")
                
                vpc_data = self.processor.vpc_data
                self.log_message(f"🔍 VPC数据状态: {len(vpc_data) if vpc_data else 0} 个工作表")
                if vpc_data:
                    for sheet_name, subnet_map in vpc_data.items():
                        self.log_message(f"  工作表 '{sheet_name}': {len(subnet_map)} 条子网")
            else:
                self.log_message("⚠️ 主处理器未初始化，使用默认VPC")
                return '默认业务系统', '默认VPC'
            
            # 提取IP候选
            try:
                ip_candidates = self.processor._extract_ip_candidates(ip_addr_or_range)
            except AttributeError:
                # 如果主处理器没有这个方法，使用备用方法
                ip_candidates = self._extract_ip_candidates_fallback(ip_addr_or_range)
            self.log_message(f"🔍 从 {ip_addr_or_range} 提取出 {len(ip_candidates)} 个IP候选")
            
            # 遍历所有工作表的VPC映射数据
            for sheet_name, subnet_map in vpc_data.items():
                for subnet, vpc_name in subnet_map.items():
                    for ip in ip_candidates[:5]:  # 只检查前5个IP以提高性能
                        if self._ip_in_subnet(ip, subnet):
                            self.log_message(f"✅ IP {ip} 匹配到VPC: {vpc_name} (工作表: {sheet_name}, 子网: {subnet})")
                            return sheet_name, vpc_name
            
            # 没有匹配到任何VPC
            self.log_message(f"⚠️ IP {ip_addr_or_range} 未匹配到任何VPC，使用默认VPC")
            return '默认业务系统', '默认VPC'
            
        except Exception as e:
            self.log_message(f"❌ 按子网匹配IP时出错: {e}")
            return '默认业务系统', '默认VPC'
    
    def _extract_ip_candidates_fallback(self, ip_addr_or_range: str) -> List[str]:
        """备用的IP候选提取方法"""
        try:
            candidates = []
            
            # 如果是逗号分隔的多个IP范围，分别处理每个范围
            if ',' in ip_addr_or_range:
                ranges = ip_addr_or_range.split(',')
                for range_part in ranges:
                    range_part = range_part.strip()
                    if range_part:
                        # 对每个范围提取IP候选
                        range_candidates = self._extract_single_range_candidates_fallback(range_part)
                        candidates.extend(range_candidates)
            
            # 如果是单个IP范围
            else:
                candidates = self._extract_single_range_candidates_fallback(ip_addr_or_range)
            
            # 去重并返回
            return list(set(candidates))
            
        except Exception as e:
            self.log_message(f"❌ 备用IP候选提取时出错: {e}")
            return [ip_addr_or_range]
    
    def _extract_single_range_candidates_fallback(self, ip_range: str) -> List[str]:
        """备用的单个IP范围候选提取方法"""
        try:
            candidates = []
            
            # 如果是IP范围，提取起始IP和结束IP
            if '-' in ip_range:
                parts = ip_range.split('-')
                if len(parts) == 2:
                    start_ip = parts[0].strip()
                    end_part = parts[1].strip()
                    
                    # 添加起始IP
                    candidates.append(start_ip)
                    
                    # 如果结束部分是数字，构造结束IP
                    if end_part.isdigit():
                        start_parts = start_ip.split('.')
                        if len(start_parts) == 4:
                            end_ip = f"{'.'.join(start_parts[:3])}.{end_part}"
                            candidates.append(end_ip)
            
            # 如果是单个IP，直接使用
            else:
                candidates.append(ip_range.strip())
            
            return candidates
            
        except Exception as e:
            self.log_message(f"❌ 备用单个范围IP候选提取时出错: {e}")
            return [ip_range]
    
    def merge_duplicate_records(self, records: List[Dict]) -> List[Dict]:
        """合并具有相同源地址和目的地址的记录"""
        try:
            merged_dict = {}
            
            for record in records:
                # 使用源地址和目的地址作为唯一键
                src_addr = record.get('src_addr', '')
                dst_addr = record.get('dst_addr', '')
                key = f"{src_addr} -> {dst_addr}"
                
                if key not in merged_dict:
                    # 第一次遇到这个组合，保存记录
                    merged_dict[key] = record.copy()
                    self.log_message(f"🔍 新记录组合: {key}")
                else:
                    # 已存在这个组合，跳过
                    self.log_message(f"⚠️ 跳过重复记录: {key}")
            
            merged_records = list(merged_dict.values())
            self.log_message(f"✅ 记录合并完成，原记录数: {len(records)}, 合并后记录数: {len(merged_records)}")
            
            return merged_records
            
        except Exception as e:
            self.log_message(f"❌ 合并记录时出错: {e}")
            return records  # 出错时返回原记录

    def merge_similar_records(self, records: List[Dict]) -> List[Dict]:
        """合并相同VPC、描述、目的地址、协议的相似记录
        
        将 vpc_name + remark + dst_addr + dst_port + protocol 相同的记录合并，
        合并时合并 src_addr 的IP列表并做CIDR合并
        """
        try:
            if not records:
                return records

            groups = {}
            for record in records:
                key = (
                    record.get('vpc_name', ''),
                    record.get('remark', '') or record.get('description', ''),
                    record.get('dst_addr', ''),
                    record.get('dst_port', ''),
                    record.get('protocol', ''),
                )
                if key not in groups:
                    groups[key] = {
                        'record': record.copy(),
                        'src_ips': [],
                    }
                src_addr = record.get('src_addr', '')
                if src_addr:
                    for ip in src_addr.split(','):
                        ip = ip.strip()
                        if ip and ip not in groups[key]['src_ips']:
                            groups[key]['src_ips'].append(ip)

            merged = []
            for key, group in groups.items():
                record = group['record']
                src_ips = group['src_ips']
                if src_ips:
                    merged_src = self.processor.normalize_and_merge_ips(','.join(src_ips))
                    record['src_addr'] = merged_src
                merged.append(record)

            if len(merged) < len(records):
                self.log_message(f"✅ 合并相似记录: {len(records)} -> {len(merged)} 条")

            return merged

        except Exception as e:
            self.log_message(f"❌ 合并相似记录时出错: {e}")
            return records

    def smart_match_vpc(self, ip_addr_or_range: str) -> Tuple[str, str]:
        """智能VPC匹配，支持IP范围和单个IP"""
        try:
            # 检查是否为IP范围
            if ',' in ip_addr_or_range or '-' in ip_addr_or_range:
                # 处理IP范围
                self.log_message(f"🔍 处理IP范围: {ip_addr_or_range}")
                
                # 解析IP范围
                ip_list = self._parse_ip_range(ip_addr_or_range)
                self.log_message(f"🔍 解析出 {len(ip_list)} 个IP地址")
                
                # 对每个IP进行VPC匹配，找到最匹配的VPC
                vpc_matches = {}
                for ip in ip_list[:10]:  # 检查前10个IP以提高性能
                    try:
                        business_system, vpc = self.match_ip_to_vpc(ip)
                        self.log_message(f"🔍 IP {ip} -> VPC: {vpc}")
                        if vpc != '默认VPC':
                            if vpc not in vpc_matches:
                                vpc_matches[vpc] = {'count': 0, 'business_system': business_system}
                            vpc_matches[vpc]['count'] += 1
                    except Exception as e:
                        self.log_message(f"⚠️ IP {ip} 匹配失败: {e}")
                        continue
                
                # 选择匹配次数最多的VPC
                if vpc_matches:
                    best_vpc = max(vpc_matches.keys(), key=lambda k: vpc_matches[k]['count'])
                    best_business_system = vpc_matches[best_vpc]['business_system']
                    self.log_message(f"✅ IP范围匹配到VPC: {best_vpc} (匹配次数: {vpc_matches[best_vpc]['count']})")
                    return best_business_system, best_vpc
                else:
                    self.log_message(f"⚠️ IP范围 {ip_addr_or_range} 无法匹配到任何VPC，使用默认VPC")
                    return '默认业务系统', '默认VPC'
            else:
                # 单个IP地址
                return self.match_ip_to_vpc(ip_addr_or_range)
                
        except Exception as e:
            self.log_message(f"❌ 智能VPC匹配时出错: {e}")
            return '默认业务系统', '默认VPC'
    
    def parse_ip_ranges(self, ip_addr_or_ranges: str) -> List[str]:
        """解析IP地址范围，返回独立的IP范围列表"""
        try:
            if not ip_addr_or_ranges:
                return []
            
            # 标准化分隔符：全角逗号、顿号、分号、换行统一为逗号
            normalized = ip_addr_or_ranges.replace('，', ',').replace('、', ',').replace(';', ',').replace('\n', ',')
            ranges = []
            for part in normalized.split(','):
                part = part.strip()
                if part:
                    ranges.append(part)
            
            return ranges
        except Exception as e:
            self.log_message(f"❌ 解析IP范围时出错: {e}")
            return [ip_addr_or_ranges]  # 出错时返回原字符串
        
        
    def write_to_xlsx_template(self, template_file: str, records: List[Dict]):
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
                max_ip_entries = 32

                def merge_ip_field(ip_str: str, field_name: str) -> str:
                    merged = self.processor.normalize_and_merge_ips(ip_str)
                    if merged:
                        count = len([x for x in merged.split(',') if x.strip()])
                        if count > max_ip_entries:
                            threshold = 0.75
                            while count > max_ip_entries and threshold >= 0.2:
                                threshold -= 0.1
                                from data_utils import merge_ips_to_networks
                                ips = [x.strip() for x in merged.split(',') if x.strip()]
                                result = merge_ips_to_networks(ips, coverage_threshold=threshold)
                                merged = ','.join(result)
                                count = len([x for x in merged.split(',') if x.strip()])
                            self.log_message(f"⚡ {field_name} IP超{max_ip_entries}条，强制合并后{count}条 (阈值={threshold:.1f})")
                    return merged

                processed_record['src_addr'] = merge_ip_field(record.get('src_addr', ''), 'src_addr')
                processed_record['dst_addr'] = merge_ip_field(record.get('dst_addr', ''), 'dst_addr')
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
            raise
    def write_to_xls_template(self, template_file: str, records: List[Dict]):
        """写入.xlsx格式模板（方法名保持兼容性）"""
        try:
            # Since both templates are now XLSX, delegate to XLSX method
            self.write_to_xlsx_template(template_file, records)
            self.log_message(f"✅ XLS模板方法已重定向到XLSX处理: {len(records)} 条记录")
        except Exception as e:
            self.log_message(f"❌ 写入XLS模板时出错: {e}")
            raise
    
    # get_xls_header_mapping method removed since both templates are now XLSX
    
    def get_template_header_mapping(self, sheet) -> Dict[str, str]:
        """读取模板表头并映射字段"""
        try:
            mapping = {}
            header_row = 1
            
            # 读取表头
            for col in range(1, sheet.max_column + 1):
                header_value = sheet.cell(row=header_row, column=col).value
                if header_value and isinstance(header_value, str):
                    header_text = header_value.strip().lower()
                    col_letter = openpyxl.utils.get_column_letter(col)
                    
                    # 根据表头文本映射到数据字段
                    if any(keyword in header_text for keyword in ['所属vpc名称', 'vpc名称']):
                        mapping[col_letter] = 'vpc_name'
                    elif any(keyword in header_text for keyword in ['防火墙名称']):
                        mapping[col_letter] = 'firewall_name'
                    elif any(keyword in header_text for keyword in ['名称', '规则名称']):
                        mapping[col_letter] = 'name'
                    elif any(keyword in header_text for keyword in ['描述', '备注']):
                        mapping[col_letter] = 'remark'
                    elif any(keyword in header_text for keyword in ['源ip', '源地址', '源ip']):
                        mapping[col_letter] = 'src_addr'
                    elif any(keyword in header_text for keyword in ['目的ip', '目的地址', '目的ip', '目的地址']):
                        mapping[col_letter] = 'dst_addr'
                    elif any(keyword in header_text for keyword in ['源端口', '本地端口']):
                        mapping[col_letter] = 'src_port'
                    elif any(keyword in header_text for keyword in ['目的端口', '对端端口', '远程端口', '目标端口']):
                        mapping[col_letter] = 'dst_port'
                    elif any(keyword in header_text for keyword in ['协议', '传输协议']):
                        mapping[col_letter] = 'protocol'
                    elif any(keyword in header_text for keyword in ['行为', '动作']):
                        mapping[col_letter] = 'action'
                    elif any(keyword in header_text for keyword in ['ip类型', 'ip版本']):
                        mapping[col_letter] = 'ip_version'
                    elif any(keyword in header_text for keyword in ['网络类型', '内网/承载网', '网络归属']):
                        mapping[col_letter] = 'network_type'
                    else:
                        # 未识别的字段，记录但不映射
                        self.log_message(f"⚠️ 未识别的模板字段: {header_value}")
            
            return mapping
            
        except Exception as e:
            self.log_message(f"❌ 读取模板表头时出错: {e}")
            return {}
    
    def get_default_header_mapping(self) -> Dict[str, str]:
        """获取默认的字段映射"""
        return {
            'A': 'vpc_name',             # VPC名称
            'B': 'name',                 # 名称
            'C': 'remark',               # 描述/备注
            'D': 'src_addr',             # 源IP
            'E': 'dst_addr',             # 目的IP
            'F': 'src_port',             # 源端口
            'G': 'dst_port',             # 目的端口
            'H': 'protocol',             # 协议
            'I': 'action',               # 行为/动作
            'J': 'ip_version',           # IP类型/版本
            'K': 'dst_carrier_network'   # 对端承载网（如果有）
        }
    
    def run(self):
        """运行GUI"""
        self.root.mainloop()

if __name__ == "__main__":
    app = PolicyProcessorGUI()
    app.run()
