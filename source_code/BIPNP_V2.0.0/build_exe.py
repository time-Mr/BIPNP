#!/usr/bin/env python3
"""
Build executable using PyInstaller
"""

import os
import sys
import subprocess
import shutil

def build_exe():
    try:
        print("Starting build process...")
        
        # Clean previous builds
        if os.path.exists('dist'):
            shutil.rmtree('dist')
        if os.path.exists('build'):
            shutil.rmtree('build')
        
        # Install PyInstaller if not available
        try:
            import PyInstaller
        except ImportError:
            print("Installing PyInstaller...")
            subprocess.check_call([sys.executable, '-m', 'pip', 'install', 'pyinstaller'])
        
        # Build the executable
        print("Building executable...")
        subprocess.check_call([
            sys.executable, 
            '-m', 
            'PyInstaller', 
            '--clean',
            '--noconfirm',
            'policy_processor_gui.spec'
        ])
        
        # Get version number for packaging
        from version import get_version
        version = get_version()
        package_dir = f'packaged_release/BIPNP_V{version}'
        
        # Copy the executable to versioned packaged_release folder
        if os.path.exists('dist/PolicyProcessorGUI.exe'):
            os.makedirs(package_dir, exist_ok=True)
            shutil.copy('dist/PolicyProcessorGUI.exe', f'{package_dir}/PolicyProcessorGUI.exe')
            print(f"Executable copied to {package_dir} folder")
        
        # Copy templates to packaged_release folder
        if os.path.exists('templates'):
            shutil.copytree('templates', f'{package_dir}/templates', dirs_exist_ok=True)
            print(f"Templates copied to {package_dir} folder")
        
        # Copy conf directory to packaged_release folder
        if os.path.exists('conf'):
            shutil.copytree('conf', f'{package_dir}/conf', dirs_exist_ok=True)
            print(f"Conf directory copied to {package_dir} folder")
        
        # Copy output directory to packaged_release folder
        if os.path.exists('处理结果'):
            shutil.copytree('处理结果', f'{package_dir}/处理结果', dirs_exist_ok=True)
            print(f"Output directory copied to {package_dir} folder")
        
        print("Build completed successfully!")
        print(f"Executable location: {package_dir}/PolicyProcessorGUI.exe")
        
    except Exception as e:
        print(f"Build failed: {e}")
        return False
    
    return True

if __name__ == "__main__":
    build_exe()
