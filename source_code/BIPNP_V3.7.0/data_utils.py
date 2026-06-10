#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Data Processing Utils - IP, port, protocol normalization
"""

import ipaddress
import re
from typing import List, Optional


DEFAULT_VALUES = {
    'src_port': '1:65535',
    'dst_port': '1:65535',
    'protocol': 'TCP',
    'action': 'ALLOW',
    'ip_version': 'V4'
}

PROTOCOL_MAPPING = {
    'tcp': 'TCP', 'udp': 'UDP', 'icmp': 'ICMP',
    'http': 'TCP', 'https': 'TCP', 'ftp': 'TCP', 'ssh': 'TCP'
}

PORT_PATTERNS = [
    r'(\d+)\s*[-~到]\s*(\d+)',
    r'(\d+)',
    r'any|any|ANY',
    r'不限|不限',
]


def normalize_ip_addresses(ip_text: str) -> str:
    """标准化IP地址格式"""
    if not ip_text or ip_text.lower() in ['any', '不限', '-']:
        return ''

    ip_text = ip_text.replace('\n', ',').replace('、', ',').replace('，', ',').replace(';', ',')
    ips = [ip.strip() for ip in ip_text.split(',') if ip.strip()]

    valid_ips = []
    for ip in ips:
        if '-' in ip and not ip.startswith('-'):
            try:
                start, end = ip.split('-', 1)
                start_ip = ipaddress.IPv4Address(start.strip())
                end_ip = ipaddress.IPv4Address(end.strip())
                if start_ip <= end_ip:
                    cidrs = ipaddress.summarize_address_range(start_ip, end_ip)
                    valid_ips.extend([str(cidr) for cidr in cidrs])
            except:
                try:
                    ipaddress.IPv4Address(ip.strip())
                    valid_ips.append(ip.strip())
                except:
                    continue
        else:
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


def parse_port_range(port_text: str) -> str:
    """解析端口范围格式"""
    if not port_text or port_text.lower() in ['any', '不限', '-']:
        return DEFAULT_VALUES['src_port']

    port_text = port_text.strip()

    # 处理各种分隔符的端口列表（如 22,3306 或 12000-12050、29093-29095）
    if ',' in port_text or '，' in port_text or ';' in port_text or '.' in port_text or '、' in port_text:
        # 按分隔符拆分，保留 - 范围信息
        parts = re.split(r'[,，;、\n.]+', port_text)
        valid_ports = []
        for p in parts:
            p = p.strip()
            if not p:
                continue
            # 检测端口范围（如 12000-12050），转为冒号格式
            range_match = re.match(r'^(\d+)\s*-\s*(\d+)$', p)
            if range_match:
                s, e = range_match.groups()
                valid_ports.append(s if s == e else f"{s}:{e}")
            elif re.match(r'^\d+$', p):
                valid_ports.append(p)
        if valid_ports and not all(p == '1' for p in valid_ports):
            return ','.join(valid_ports)
        return DEFAULT_VALUES['src_port']

    # 处理"12000-12050"范围格式（减号表示范围，统一转为冒号）
    if '-' in port_text and port_text.count('-') == 1:
        match = re.match(r'(\d+)\s*-\s*(\d+)', port_text)
        if match:
            start, end = match.groups()
            return start if start == end else f"{start}:{end}"

    # 处理"1到65535"格式
    if '到' in port_text:
        match = re.search(r'(\d+)\s*到\s*(\d+)', port_text)
        if match:
            start, end = match.groups()
            return start if start == end else f"{start}:{end}"

    # 处理"1：65535"格式（中文冒号）
    if '：' in port_text:
        match = re.search(r'(\d+)\s*：\s*(\d+)', port_text)
        if match:
            start, end = match.groups()
            return start if start == end else f"{start}:{end}"

    # 处理"1:65535"格式（英文冒号）
    if ':' in port_text and port_text.count(':') == 1:
        match = re.search(r'(\d+)\s*:\s*(\d+)', port_text)
        if match:
            start, end = match.groups()
            return start if start == end else f"{start}:{end}"

    # 尝试各种端口格式
    for pattern in PORT_PATTERNS:
        match = re.search(pattern, port_text, re.IGNORECASE)
        if match:
            if pattern == r'(\d+)\s*[-~到]\s*(\d+)':
                start, end = match.groups()
                return start if start == end else f"{start}:{end}"
            elif pattern == r'(\d+)':
                port_num = match.group(1)
                if port_num == '1':
                    return DEFAULT_VALUES['src_port']
                else:
                    return port_num
            else:
                return DEFAULT_VALUES['src_port']

    return DEFAULT_VALUES['src_port']


def normalize_protocol(protocol_text: str) -> str:
    """标准化协议"""
    if not protocol_text:
        return DEFAULT_VALUES['protocol']
    return PROTOCOL_MAPPING.get(protocol_text.strip().lower(), protocol_text.upper())


def merge_ips_to_networks(ip_list: List[str], coverage_threshold: float = 0.75) -> List[str]:
    """将IP地址列表合并为最优的子网

    Args:
        ip_list: IP地址列表
        coverage_threshold: 子网覆盖阈值，子网中实际命中的IP比例超过此值才合并(默认75%)
    """
    if not ip_list:
        return []

    single_ips = []
    cidr_networks = []

    for ip in ip_list:
        if '/' in ip:
            cidr_networks.append(ip)
        else:
            single_ips.append(ip)

    single_ips = list(dict.fromkeys(single_ips))

    if not single_ips:
        return cidr_networks

    ip_ints = sorted(set(int(ipaddress.IPv4Address(ip)) for ip in single_ips))
    ip_set = set(ip_ints)
    merged_networks = []

    i = 0
    while i < len(ip_ints):
        start_ip = ip_ints[i]
        max_end = start_ip
        j = i + 1

        while j < len(ip_ints) and ip_ints[j] == max_end + 1:
            max_end = ip_ints[j]
            j += 1

        range_size = max_end - start_ip + 1

        if range_size == 1:
            merged_networks.append(str(ipaddress.IPv4Address(start_ip)))
            i = j
            continue

        network = _find_best_network_with_coverage(start_ip, max_end, ip_set, coverage_threshold)
        if network:
            merged_networks.append(network)
        else:
            for k in range(i, j):
                merged_networks.append(str(ipaddress.IPv4Address(ip_ints[k])))

        i = j

    return cidr_networks + merged_networks


def _find_best_network_with_coverage(start_int: int, end_int: int, ip_set: set,
                                       coverage_threshold: float = 0.75) -> Optional[str]:
    """找到包含指定IP范围的最佳子网，确保不会过度覆盖"""
    try:
        start_ip = ipaddress.IPv4Address(start_int)
        end_ip = ipaddress.IPv4Address(end_int)
        range_size = end_int - start_int + 1

        if range_size == 1:
            return str(start_ip)

        for prefix_len in range(32, 23, -1):
            try:
                network = ipaddress.IPv4Network(f"{start_ip}/{prefix_len}", strict=False)
                if not (network.network_address <= start_ip <= network.broadcast_address and
                        network.network_address <= end_ip <= network.broadcast_address):
                    continue

                network_size = network.num_addresses
                if network_size > range_size * 3:
                    continue

                # 如果原始IP中同时包含子网的网络地址和广播地址，
                # 说明这些地址应该作为可用主机，当前子网太小，尝试更大子网
                net_addr_int = int(network.network_address)
                bcast_addr_int = int(network.broadcast_address)
                if (net_addr_int in ip_set) and (bcast_addr_int in ip_set):
                    continue

                network_start = int(network.network_address)
                network_end = int(network.broadcast_address)
                hit_count = sum(1 for ip_int in ip_set
                               if network_start <= ip_int <= network_end)
                network_ip_count = network_end - network_start + 1
                hit_ratio = hit_count / network_ip_count

                if hit_ratio >= coverage_threshold:
                    return str(network)
            except:
                continue

        return None
    except:
        return None


def _find_best_network(start_int: int, end_int: int) -> Optional[str]:
    """找到包含指定IP范围的最佳子网(兼容旧接口)"""
    try:
        start_ip = ipaddress.IPv4Address(start_int)
        end_ip = ipaddress.IPv4Address(end_int)
        range_size = end_int - start_int + 1

        if range_size == 1:
            return str(start_ip)

        for prefix_len in [32, 31, 30, 29, 28, 27, 26, 25, 24]:
            try:
                network = ipaddress.IPv4Network(f"{start_ip}/{prefix_len}", strict=False)
                if (network.network_address <= start_ip <= network.broadcast_address and
                    network.network_address <= end_ip <= network.broadcast_address):
                    network_size = network.num_addresses
                    if network_size <= range_size * 3:
                        return str(network)
            except:
                continue

        return None
    except:
        return None


def parse_ip_range(range_str: str) -> List[str]:
    """解析IP范围字符串为IP地址列表"""
    try:
        range_str = range_str.strip()
        parts = range_str.split('-')
        if len(parts) != 2:
            return []

        start_part = parts[0].strip()
        end_part = parts[1].strip()

        if '.' in end_part and '.' in start_part:
            start_ip = ipaddress.IPv4Address(start_part)
            end_ip = ipaddress.IPv4Address(end_part)
        else:
            start_ip = ipaddress.IPv4Address(start_part)
            start_parts = str(start_ip).split('.')
            end_parts = end_part.split('.')

            if len(end_parts) == 1:
                end_ip_str = f"{start_parts[0]}.{start_parts[1]}.{start_parts[2]}.{end_parts[0]}"
                end_ip = ipaddress.IPv4Address(end_ip_str)
            else:
                return []

        if start_ip > end_ip:
            return []

        range_size = int(end_ip) - int(start_ip) + 1
        if range_size > 1000:
            range_size = 1000

        return [str(start_ip + i) for i in range(range_size)]
    except:
        return []