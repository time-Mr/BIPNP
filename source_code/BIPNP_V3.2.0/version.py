#!/usr/bin/env python3
"""
Version information for Policy Processor GUI
"""

VERSION = "3.2.0"
BUILD_DATE = "2026-05-10"
AUTHOR = "Policy Processor Team"
DESCRIPTION = "Network Policy Processor with IP Merging and VPC Mapping"

def get_version():
    """Get version string"""
    return VERSION

def get_version_info():
    """Get full version information"""
    return {
        "version": VERSION,
        "build_date": BUILD_DATE,
        "author": AUTHOR,
        "description": DESCRIPTION
    }
