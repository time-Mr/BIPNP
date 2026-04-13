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
        
        # Copy the executable to packaged_release folder
        if os.path.exists('dist/PolicyProcessorGUI.exe'):
            os.makedirs('packaged_release', exist_ok=True)
            shutil.copy('dist/PolicyProcessorGUI.exe', 'packaged_release/PolicyProcessorGUI.exe')
            print("Executable copied to packaged_release folder")
        
        # Copy templates to packaged_release folder
        if os.path.exists('templates'):
            shutil.copytree('templates', 'packaged_release/templates', dirs_exist_ok=True)
            print("Templates copied to packaged_release folder")
        
        # Copy conf directory to packaged_release folder
        if os.path.exists('conf'):
            shutil.copytree('conf', 'packaged_release/conf', dirs_exist_ok=True)
            print("Conf directory copied to packaged_release folder")
        
        # Copy output directory to packaged_release folder
        if os.path.exists('处理结果'):
            shutil.copytree('处理结果', 'packaged_release/处理结果', dirs_exist_ok=True)
            print("Output directory copied to packaged_release folder")
        
        print("Build completed successfully!")
        print(f"Executable location: packaged_release/PolicyProcessorGUI.exe")
        
    except Exception as e:
        print(f"Build failed: {e}")
        return False
    
    return True

if __name__ == "__main__":
    build_exe()
