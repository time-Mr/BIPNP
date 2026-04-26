# BIPNP Launch Script
# Usage: python run.py [option]

import sys
import os

# Fix encoding BEFORE any imports
if sys.platform == 'win32':
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

def main():
    if len(sys.argv) < 2:
        run_gui()
    else:
        cmd = sys.argv[1]
        if cmd in ['-h', '--help']:
            print_help()
        elif cmd in ['-g', '--gui']:
            run_gui()
        elif cmd in ['-c', '--cli']:
            run_cli()
        elif cmd in ['-t', '--test']:
            run_test()
        else:
            print("Unknown option: " + cmd)
            print_help()


def print_help():
    print("""
BIPNP - Smart Policy Processor

Usage: python run.py [option]

Options:
  -g, --gui     Launch GUI (default)
  -c, --cli     CLI mode process policy files
  -t, --test   Run tests
  -h, --help   Show help
    """.strip())


def run_gui():
    print("Launching GUI...")
    from policy_processor_gui import PolicyProcessorGUI
    app = PolicyProcessorGUI()
    app.run()


def run_cli():
    print("Running CLI mode...")
    from smart_policy_processor import SmartPolicyProcessor

    processor = SmartPolicyProcessor()
    policy_dir = "策略单"
    output_dir = "处理结果"

    if not os.path.exists(policy_dir):
        print("[ERROR] Policy dir not found: " + policy_dir)
        return

    if not os.path.exists(output_dir):
        os.makedirs(output_dir)

    processor.process_all_files(policy_dir, output_dir)
    print("Done! Output: " + output_dir + "/")

def run_test():
    print("Running tests...")
    from vpc_matcher import VPCMatcher
    from header_detector import HeaderDetector
    from data_utils import normalize_ip_addresses, parse_port_range, normalize_protocol
    import openpyxl

    print("\n=== Test data_utils ===")
    print("normalize_ip_addresses: " + normalize_ip_addresses('10.0.0.1'))
    print("parse_port_range: " + parse_port_range('80-443'))
    print("normalize_protocol: " + normalize_protocol('tcp'))

    print("\n=== Test vpc_matcher ===")
    matcher = VPCMatcher()
    matcher.load_vpc_mapping()
    print("VPC count: " + str(matcher.get_vpc_count()))

    bs, vpc = matcher.match_ip_to_vpc("10.252.241.100")
    print("Match 10.252.241.100: " + bs + ", " + vpc)

    print("\n=== Test header_detector ===")
    files = [f for f in os.listdir("策略单") if f.endswith('.xlsx')]
    if files:
        wb = openpyxl.load_workbook("策略单/" + files[0], data_only=False)
        sheet = wb.active
        detector = HeaderDetector()
        row, mapping = detector.detect_header_row(sheet)
        print("Header row: " + str(row))
        print("Mapping: " + str(mapping))
        wb.close()

    print("\n=== Tests passed ===")


if __name__ == "__main__":
    main()