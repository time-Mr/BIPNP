# Policy Processor GUI

## Description
A GUI application for processing network policy files with IP address merging and VPC mapping capabilities.

## Features
- Excel file processing with highlighted cell detection
- IP address normalization and subnet merging
- VPC mapping and business system identification
- Template-based output generation
- Support for both internal and carrier network types

## Installation

### For Source Code Users
1. Ensure Python 3.7+ is installed
2. Install dependencies:
   ```
   pip install -r requirements.txt
   ```
3. Run the application:
   ```
   python policy_processor_gui.py
   ```

### For Executable Users
1. Download the packaged release
2. Extract to a folder
3. Run `PolicyProcessorGUI.exe`

## Usage
1. Launch the application
2. Select the Excel file to process
3. Configure VPC mapping file (optional)
4. Click "Process" to start
5. Results will be saved in the " 20260413_002819.xlsx" folder

## File Structure
- `templates/`: Template files for output
- ` 20260413_002819.xlsx/`: Processing results directory
- `templates/ 20260413_002819.xlsx.xlsx`: VPC mapping configuration

## Requirements
- Python 3.7+
- openpyxl
- pandas
- tkinter (usually included with Python)

## Notes
- The application automatically detects highlighted cells (yellow color: FFFFFF00)
- IP addresses are normalized and merged into CIDR blocks when possible
- Output files are generated based on business system templates

## Troubleshooting
- If the executable doesn't start, ensure all required files are in the same directory
- For path issues, make sure the templates folder is present
- Check the log output for detailed error information
