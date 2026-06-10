#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Smart Header Detector - Header detection module
"""

import ipaddress
from typing import Dict, List, Tuple


class HeaderDetector:
    """智能表头检测器"""

    def __init__(self):
        self.config = self._load_header_patterns()
        self._valid_ip_cache = set()

    def _load_header_patterns(self) -> Dict:
        return {
            'header_patterns': {
                'standard': {
                    '方向': 'direction', '访问方向': 'direction', '流向': 'direction',
                    '网络类型': 'network_type', '网络类型(内网/承载网)': 'network_type',
                    '源端口': 'src_port', '目的端口': 'dst_port', '协议': 'protocol',
                    '备注': 'remark', '描述': 'remark', '说明': 'remark',
                    '策略用途': 'remark', '用途': 'remark', '备注信息': 'remark',
                    '策略描述': 'remark',
                    'vpc名称': 'vpc_name', 'VPC名称': 'vpc_name',
                    '动作': 'action', 'IP版本': 'ip_version',
                },
                'src_addr': [
                    '源地址（内网）', '源地址(内网)', '源地址', '源IP', '源IP地址',
                    'source address', 'src address', 'src ip'
                ],
                'dst_addr': [
                    '目的地址', '目的地址（内网）', '目标地址', '目的IP', '目的IP地址',
                    '目标IP地址', 'destination address', 'dst address', 'dst ip'
                ],
                'src_nat': [
                    '源地址对应的映射IP', '源地址对应的映射IP（承载网）', '源地址承载网',
                    '源映射地址', '源NAT地址', 'source nat', '本端NAT',
                    '源承载网IP', '源承载网', '承载网IP(源)', '源映射IP',
                    'src_nat', 'src nat', '源NAT', '源nat',
                ],
                'dst_nat': [
                    '目的地址对应的映射IP', '目的地址对应的映射IP（承载网）', '目的地址承载网',
                    '目的映射地址', '目的NAT地址', 'destination nat', '对端NAT',
                    '目的承载网IP', '目的承载网', '承载网IP(目的)', '目的映射IP',
                    'dst_nat', 'dst nat', '目的NAT', '目的nat',
                ],
            },
            'min_header_matches': 2,
        }

    def is_valid_ip(self, ip_str: str) -> bool:
        """检查是否是有效的IP地址"""
        if ip_str in self._valid_ip_cache:
            return True
        try:
            ipaddress.ip_address(ip_str.strip())
            self._valid_ip_cache.add(ip_str)
            return True
        except ValueError:
            return False

    def detect_header_row(self, sheet) -> Tuple[int, Dict[str, int]]:
        """智能检测表头行"""
        max_row = min(10, sheet.max_row)
        max_col = min(20, sheet.max_column)

        best_row = 0
        best_mapping = {}
        best_score = 0

        for row in range(1, max_row + 1):
            mapping = {}
            score = 0

            for col in range(1, max_col + 1):
                cell_val = sheet.cell(row=row, column=col).value
                if not cell_val or not isinstance(cell_val, str):
                    continue

                cell_text = cell_val.strip().replace('\n', ' ').replace('\r', ' ')

                for field_name, patterns in self.config['header_patterns'].items():
                    if isinstance(patterns, list):
                        for pattern in patterns:
                            pattern_clean = pattern.replace('（）', '').replace('()', '').strip()
                            if pattern_clean == cell_text or pattern_clean in cell_text:
                                if field_name not in mapping:
                                    mapping[field_name] = col
                                    score += 1
                                    break
                    elif isinstance(patterns, dict):
                        for pattern, fname in patterns.items():
                            pattern_clean = pattern.replace('（）', '').replace('()', '').strip()
                            if pattern_clean == cell_text:
                                if fname not in mapping:
                                    mapping[fname] = col
                                    score += 1
                                    break

            # 检查是否包含IP地址数据
            has_ip_data = False
            if score >= self.config['min_header_matches']:
                for col in range(1, max_col + 1):
                    cell_val = sheet.cell(row=row, column=col).value
                    if cell_val and isinstance(cell_val, str) and ('.' in cell_val and '/' in cell_val or self.is_valid_ip(cell_val.strip())):
                        has_ip_data = True
                        break

            if score > best_score and score >= self.config['min_header_matches']:
                if has_ip_data:
                    best_score = score + 10
                else:
                    best_score = score
                best_row = row
                best_mapping = mapping

        return best_row, best_mapping


def detect_header_row(sheet) -> Tuple[int, Dict[str, int]]:
    """便捷函数：检测表头行"""
    detector = HeaderDetector()
    return detector.detect_header_row(sheet)