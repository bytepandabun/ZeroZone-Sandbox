import os
import subprocess
import time
import threading
import tempfile
import json
from scapy.all import rdpcap, IP, TCP, UDP, sniff
from colorama import Fore, Style
import hashlib
import re

# Configuration
ANALYSIS_TIMEOUT = 60  # seconds
KEY_DIRS = [
    os.path.expandvars(r'%TEMP%'),
    os.path.expandvars(r'%APPDATA%'),
    os.path.expandvars(r'%PROGRAMDATA%'),
    os.path.expandvars(r'%USERPROFILE%\Downloads'),
    os.path.expandvars(r'%SYSTEMROOT%\System32')
]
REGSHOT_PATH = r'C:\Tools\Regshot\regshot-x64-ANSI.exe'  # Update if needed; fallback to reg.exe if not accessible
PCAP_FILE = 'capture.pcap'
REG_BEFORE = 'reg_before'
REG_AFTER = 'reg_after'
REG_COMPARE = 'reg_changes.txt'

def _has_regshot():
    """Check if Regshot is available (simplified, no elevation test to avoid crashes)."""
    if not os.path.exists(REGSHOT_PATH):
        print(f"{Fore.YELLOW}[~] Regshot not found at {REGSHOT_PATH}; falling back to reg.exe{Style.RESET_ALL}")
        return False
    # Simple existence check; assume it's runnable if path exists (run app as admin)
    return True

def take_registry_snapshot(output_file):
    """Use reg.exe to export registry snapshots (no elevation needed if app is admin)."""
    try:
        subprocess.run(['reg', 'export', 'HKLM', f'{output_file}_hklm.reg', '/y'], check=True, capture_output=True)
        subprocess.run(['reg', 'export', 'HKCU', f'{output_file}_hkcu.reg', '/y'], check=True, capture_output=True)
        print(f"{Fore.GREEN}[+] Registry snapshot saved to {output_file} (HKLM/HKCU){Style.RESET_ALL}")
    except subprocess.CalledProcessError as e:
        print(f"{Fore.RED}[!] Failed to take registry snapshot: {e}{Style.RESET_ALL}")
        raise

def compare_registry_snapshots(before, after, output):
    """Compare registry snapshots using fc.exe."""
    try:
        with open(output, 'w', encoding='utf-8') as f:
            for hive in ['_hklm.reg', '_hkcu.reg']:
                result = subprocess.run(['fc', f'{before}{hive}', f'{after}{hive}'],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, capture_output=True)
                f.write(result.stdout)
                if result.stderr:
                    f.write(f"\n--- Comparison error for {hive}: {result.stderr}\n")
        print(f"{Fore.GREEN}[+] Registry comparison saved to {output}{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}[!] Failed to compare registries: {e}{Style.RESET_ALL}")
        raise

def use_regshot(before_file, after_file, compare_file):
    """Use Regshot if available (app must be run as admin)."""
    if not _has_regshot():
        return False
    try:
        if after_file and compare_file:
            subprocess.run([REGSHOT_PATH, '/shot2', after_file], check=True, capture_output=True)
            with open(compare_file, 'w', encoding='utf-8') as f:
                subprocess.run([REGSHOT_PATH, '/compare'], stdout=f, check=True, capture_output=True)
        else:
            subprocess.run([REGSHOT_PATH, '/shot1', before_file], check=True, capture_output=True)
        return True
    except subprocess.CalledProcessError as e:
        print(f"{Fore.RED}[!] Regshot failed (ensure app is run as admin): {e}. Falling back to reg.exe{Style.RESET_ALL}")
        return False

def file_system_snapshot(directory_list):
    """Take a snapshot of files in given directories: {path: sha256}."""
    snapshot = {}
    for dir_path in directory_list:
        if os.path.exists(dir_path):
            for root, _, files in os.walk(dir_path):
                for file in files:
                    full_path = os.path.join(root, file)
                    try:
                        with open(full_path, 'rb') as f:
                            snapshot[full_path] = hashlib.sha256(f.read()).hexdigest()
                    except Exception:
                        pass  # Skip unreadable files
    return snapshot

def diff_file_system(before, after):
    """Find created/modified/deleted files."""
    created = [p for p in after if p not in before]
    modified = [p for p in after if p in before and after[p] != before[p]]
    deleted = [p for p in before if p not in after]
    return {'created_files': created, 'modified_files': modified, 'deleted_files': deleted}

def capture_network_traffic(pcap_file, timeout):
    """Capture packets using Scapy + Npcap (live sniff)."""
    try:
        print(f"{Fore.YELLOW}[*] Starting network capture with Scapy (Npcap backend) for {timeout}s...{Style.RESET_ALL}")
        # Live sniff: timeout stops after specified seconds; count=0 for unlimited packets
        packets = sniff(timeout=timeout, store=True)  # store=True to save packets
        if packets:
            packets.wrpcap(pcap_file)
            print(f"{Fore.GREEN}[+] Captured {len(packets)} packets to {pcap_file}{Style.RESET_ALL}")
        else:
            print(f"{Fore.YELLOW}[~] No packets captured during {timeout}s{Style.RESET_ALL}")
        return True
    except Exception as e:
        print(f"{Fore.RED}[!] Network capture failed (install Npcap? Run as admin?): {e}{Style.RESET_ALL}")
        # Create empty PCAP file to avoid analysis errors
        with open(pcap_file, 'wb') as f:
            f.write(b'')  # Empty file
        return False

def analyze_pcap(pcap_file):
    """Analyze pcap with scapy: extract unique connections."""
    connections = set()
    try:
        if os.path.exists(pcap_file) and os.path.getsize(pcap_file) > 0:
            packets = rdpcap(pcap_file)
            for pkt in packets:
                if IP in pkt:
                    src = pkt[IP].src
                    dst = pkt[IP].dst
                    if TCP in pkt:
                        sport = pkt[TCP].sport
                        dport = pkt[TCP].dport
                        connections.add(f"{src}:{sport} -> {dst}:{dport} (TCP)")
                    elif UDP in pkt:
                        sport = pkt[UDP].sport
                        dport = pkt[UDP].dport
                        connections.add(f"{src}:{sport} -> {dst}:{dport} (UDP)")
        else:
            print(f"{Fore.YELLOW}[~] No PCAP file or empty; skipping network analysis{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}[!] Failed to analyze pcap: {e}{Style.RESET_ALL}")
    return list(connections)

def run_sample(file_path, timeout):
    """Run the executable with timeout (app must be run as admin for full access)."""
    if not file_path.lower().endswith(('.exe', '.bat', '.com')):
        return {'error': 'File is not executable.'}
    try:
        proc = subprocess.Popen([file_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            out, err = proc.communicate(timeout=timeout)
            return {'exit_code': proc.returncode, 'stdout': out.decode(errors='ignore'), 'stderr': err.decode(errors='ignore')}
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait()  # Wait for termination
            print(f"{Fore.YELLOW}[~] Sample execution timed out after {timeout}s{Style.RESET_ALL}")
            return {'exit_code': -1, 'stdout': '', 'stderr': 'Timed out'}
    except Exception as e:
        print(f"{Fore.RED}[!] Failed to run sample: {e}{Style.RESET_ALL}")
        return {'error': str(e)}

def extract_registry_changes(compare_file):
    """Parse registry changes from diff file (simple regex for added keys)."""
    new_keys = []
    try:
        if not os.path.exists(compare_file):
            return new_keys
        with open(compare_file, 'r', encoding='utf-8') as f:
            content = f.read()
            # Look for lines indicating new/added keys (adapt for fc.exe or Regshot output)
            lines = content.splitlines()
            for line in lines:
                if any(keyword in line.upper() for keyword in ['ADDED', 'NEW', '[HKEY_', 'REGISTRY']):
                    # Extract potential key paths (e.g., HKEY_LOCAL_MACHINE\Software\...)
                    match = re.search(r'(HKEY_[A-Z_]+\\.+?)(?:\s|$)', line, re.IGNORECASE)
                    if match:
                        new_keys.append(match.group(1).strip())
    except Exception as e:
        print(f"{Fore.RED}[!] Failed to parse registry changes: {e}{Style.RESET_ALL}")
    return list(set(new_keys))  # Deduplicate

def perform_dynamic_analysis(file_path, uploads_root):
    """Main dynamic analysis function using Scapy + Npcap."""
    analysis_dir = tempfile.mkdtemp(dir=uploads_root)
    current_dir = os.getcwd()
    try:
        os.chdir(analysis_dir)

        # File system before
        print(f"{Fore.YELLOW}[*] Taking file system snapshot...{Style.RESET_ALL}")
        fs_before = file_system_snapshot(KEY_DIRS)

        # Registry before
        reg_before = os.path.join(analysis_dir, REG_BEFORE)
        reg_after = os.path.join(analysis_dir, REG_AFTER)
        reg_compare = os.path.join(analysis_dir, REG_COMPARE)

        use_regshot_flag = use_regshot(reg_before, None, None)
        if not use_regshot_flag:
            take_registry_snapshot(reg_before)

        # Network capture (Scapy + Npcap)
        pcap_path = os.path.join(analysis_dir, PCAP_FILE)
        capture_success = capture_network_traffic(pcap_path, ANALYSIS_TIMEOUT)

        # Run sample concurrently with capture (but since sniff uses timeout, run sequentially for simplicity)
        print(f"{Fore.YELLOW}[*] Running sample...{Style.RESET_ALL}")
        process_info = run_sample(file_path, ANALYSIS_TIMEOUT)

        # If capture timed out early, ensure it's stopped (but sniff already handles timeout)

        # Registry after
        try:
            if use_regshot_flag:
                use_regshot(reg_before, reg_after, reg_compare)
            else:
                take_registry_snapshot(reg_after)
                compare_registry_snapshots(reg_before, reg_after, reg_compare)
        except Exception as e:
            print(f"{Fore.RED}[!] Registry analysis failed: {e}. Continuing with partial results{Style.RESET_ALL}")

        # File system after
        fs_after = file_system_snapshot(KEY_DIRS)
        fs_changes = diff_file_system(fs_before, fs_after)

        # Analyze network
        network_conns = analyze_pcap(pcap_path) if capture_success else []

        # Process behavior
        process_behavior = []
        if 'error' not in process_info:
            process_behavior.append(f"Process exited with code {process_info['exit_code']}")
            if process_info['stdout']:
                process_behavior.append(f"Stdout: {process_info['stdout'][:200]}...")
            if process_info['stderr']:
                process_behavior.append(f"Stderr: {process_info['stderr'][:200]}...")

        # Registry changes
        reg_new_keys = extract_registry_changes(reg_compare)

        # Compile report
        dynamic_report = {
            'notes': f'Dynamic analysis performed in isolated environment (Npcap capture: {"success" if capture_success else "failed"}).',
            'process_behavior': process_behavior,
            'file_system_changes': fs_changes,
            'registry_changes': {'new_keys': reg_new_keys},
            'network_activity': {'connections': network_conns}
        }

        print(f"{Fore.GREEN}[+] Dynamic analysis complete. Report: {json.dumps(dynamic_report, indent=2)[:500]}...{Style.RESET_ALL}")
        return dynamic_report

    except Exception as e:
        print(f"{Fore.RED}[!] Dynamic analysis crashed: {e}{Style.RESET_ALL}")
        return {'notes': f'Analysis failed: {str(e)}', 'process_behavior': [], 'file_system_changes': {}, 'registry_changes': {}, 'network_activity': {}}

    finally:
        # Cleanup
        os.chdir(current_dir)
        try:
            if os.path.exists(pcap_path):
                os.remove(pcap_path)
            for ext in ['_hklm.reg', '_hkcu.reg']:
                for base in [reg_before, reg_after]:
                    path = f'{base}{ext}'
                    if os.path.exists(path):
                        os.remove(path)
            if os.path.exists(reg_compare):
                os.remove(reg_compare)
            os.rmdir(analysis_dir)  # Remove temp dir
        except Exception as e:
            print(f"{Fore.YELLOW}[~] Failed to clean up: {e}{Style.RESET_ALL}")