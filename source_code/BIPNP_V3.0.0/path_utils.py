#!/usr/bin/env python3
"""
Path utilities for Policy Processor
Handles path resolution for both development and packaged environments
"""

import os
import sys

def get_project_root():
    """Get the project root directory"""
    if getattr(sys, 'frozen', False):
        # Running as packaged executable
        return os.path.dirname(sys.executable)
    else:
        # Running as script
        return os.path.dirname(os.path.abspath(__file__))

def get_resource_path(relative_path):
    """Get absolute path to resource file"""
    return os.path.join(get_project_root(), relative_path)

def get_templates_path():
    """Get templates directory path"""
    return get_resource_path('templates')

def get_conf_path():
    """Get conf directory path"""
    return get_resource_path('conf')

def get_output_path():
    """Get output directory path"""
    return get_resource_path('处理结果')

def get_vpc_mapping_path():
    """Get default VPC mapping file path"""
    return os.path.join(get_conf_path(), '网段与名称映射表.xlsx')

def get_icon_path():
    """Get icon file path"""
    return os.path.join(get_conf_path(), 'icon.ico')
