#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VPC Matcher - VPC and firewall matching module
"""

import ipaddress
import os
import openpyxl
from typing import Dict, List, Tuple, Optional


def log(msg):
    print(msg)


class VPCMatcher:
    """VPC匹配器"""

    def __init__(self, project_root: str = None):
        if project_root is None:
            project_root = os.path.dirname(os.path.abspath(__file__))
        self.project_root = project_root
        self.vpc_mapping: Dict[str, str] = {}
        self.firewall_mapping: Dict[str, str] = {}
        self.subnet_to_sheet: Dict[str, str] = {}

    def load_vpc_mapping(self, mapping_file: str = "网段与名称映射表.xlsx") -> None:
        """加载VPC映射表和防火墙名称映射"""
        if not os.path.isabs(mapping_file):
            mapping_file = os.path.join(self.project_root, mapping_file)
        if not os.path.exists(mapping_file):
            mapping_file = os.path.join(self.project_root, "conf", os.path.basename(mapping_file))

        if not os.path.exists(mapping_file):
            log(f"[WARN] VPC mapping file not found: {mapping_file}")
            return

        wb = openpyxl.load_workbook(mapping_file, data_only=True)

        self.vpc_mapping.clear()
        self.firewall_mapping.clear()
        self.subnet_to_sheet.clear()

        for sheet_name in wb.sheetnames:
            sheet = wb[sheet_name]
            for row in range(2, sheet.max_row + 1):
                subnet = sheet.cell(row=row, column=1).value
                vpc = sheet.cell(row=row, column=2).value
                firewall = sheet.cell(row=row, column=3).value if sheet.max_column >= 3 else None

                if subnet and vpc:
                    subnet_str = str(subnet).strip()
                    vpc_str = str(vpc).strip()

                    if '\n' in subnet_str or '\r' in subnet_str:
                        subnets = subnet_str.replace('\r', '').split('\n')
                        for single_subnet in subnets:
                            single_subnet = single_subnet.strip()
                            if single_subnet and '/' in single_subnet:
                                self.vpc_mapping[single_subnet] = vpc_str
                                self.subnet_to_sheet[single_subnet] = sheet_name
                                if firewall:
                                    self.firewall_mapping[single_subnet] = str(firewall).strip()
                    else:
                        if '/' in subnet_str:
                            self.vpc_mapping[subnet_str] = vpc_str
                            self.subnet_to_sheet[subnet_str] = sheet_name
                            if firewall:
                                self.firewall_mapping[subnet_str] = str(firewall).strip()

        wb.close()
        log(f"[OK] Loaded VPC mapping: {len(self.vpc_mapping)} records")

    def match_ip_to_vpc(self, ip_addr: str) -> Tuple[str, str]:
        """匹配IP到VPC，返回 (业务系统, VPC名称)"""
        if not ip_addr:
            return '默认业务系统', '默认VPC'

        if not self.vpc_mapping:
            return '默认业务系统', '默认VPC'

        ip_str = str(ip_addr).replace('\n', ',').replace('、', ',').replace('，', ',').replace(';', ',').replace(' ', ',')
        ips = [ip.strip() for ip in ip_str.split(',') if ip.strip()]

        for ip in ips:
            if '/' in ip:
                try:
                    network = ipaddress.IPv4Network(ip, strict=False)
                    if ip in self.vpc_mapping:
                        return self.subnet_to_sheet.get(ip, '默认业务系统'), self.vpc_mapping[ip]
                    for subnet, vpc in self.vpc_mapping.items():
                        if '/' in subnet:
                            try:
                                subnet_network = ipaddress.IPv4Network(subnet, strict=False)
                                if network.subnet_of(subnet_network) or subnet_network.subset_of(network):
                                    return self.subnet_to_sheet.get(subnet, '默认业务系统'), vpc
                            except:
                                continue
                except:
                    continue
            else:
                try:
                    addr = ipaddress.IPv4Address(ip)
                    if ip in self.vpc_mapping:
                        return self.subnet_to_sheet.get(ip, '默认业务系统'), self.vpc_mapping[ip]
                    for subnet, vpc in self.vpc_mapping.items():
                        if '/' in subnet:
                            try:
                                subnet_network = ipaddress.IPv4Network(subnet, strict=False)
                                if addr in subnet_network:
                                    return self.subnet_to_sheet.get(subnet, '默认业务系统'), vpc
                            except:
                                continue
                except:
                    continue

        return '默认业务系统', '默认VPC'

    def get_firewall_name(self, ip_addr: str) -> str:
        """根据IP地址获取防火墙名称"""
        if not ip_addr:
            return ''

        ips = [ip.strip() for ip in ip_addr.replace('\n', ',').replace(';', ',').split(',') if ip.strip()]

        for ip in ips:
            if '/' in ip:
                try:
                    network = ipaddress.IPv4Network(ip, strict=False)
                    if ip in self.firewall_mapping:
                        return self.firewall_mapping[ip]
                    network_addr = str(network.network_address)
                    if network_addr in self.firewall_mapping:
                        return self.firewall_mapping[network_addr]
                except:
                    continue
            else:
                try:
                    addr = ipaddress.IPv4Address(ip)
                    if ip in self.firewall_mapping:
                        return self.firewall_mapping[ip]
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

    def get_vpc_count(self) -> int:
        return len(self.vpc_mapping)


def create_matcher(project_root: str = None) -> VPCMatcher:
    """便捷函数：创建VPC匹配器"""
    return VPCMatcher(project_root)