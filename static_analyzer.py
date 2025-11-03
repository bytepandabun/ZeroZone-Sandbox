import hashlib
import os
import pefile
import re
import math
import yara
import datetime
import mimetypes
from colorama import Fore, Style
try:
    import magic
    HAS_MAGIC = True
except ImportError:
    HAS_MAGIC = False

# --- Configuration ---
MIN_STRING_LENGTH = 4
HIGH_ENTROPY_THRESHOLD = 7.0  # Entropy threshold for potential obfuscation or packing
SUSPICIOUS_SECTION_NAMES = {
    '.upx', '.aspack', '.vmp', '.themis', '.rcdata', 'upx0', 'upx1', 'UPX!',
    'UPX0', 'UPX1', 'VIRUS', 'packer', '.data', '.text'
}  # Common packer section names and suspicious names

# Suspicious keywords for string analysis, expanded for installer and malware detection
SUSPICIOUS_KEYWORDS = [
    r'cmd\.exe', r'powershell', r'wmic', r'taskkill', r'schtasks', r'reg\.exe',
    r'http[s]?://[^\\s]+', r'VirtualAlloc', r'CreateRemoteThread', r'WriteProcessMemory',
    r'LoadLibrary', r'OpenProcess', r'DisableRealtimeMonitoring', r'SeDebugPrivilege',
    r'runonce', r'malware', r'payload', r'backdoor',
    r'WinExec', r'ShellExecute', r'CreateMutex', r'LookupPrivilegeValue',
    r'DeleteFile', r'MoveFile', r'WriteFile', r'ReadFile'
]
SUSPICIOUS_PATTERNS_REGEX = re.compile('|'.join(SUSPICIOUS_KEYWORDS), re.IGNORECASE)


# --- Analysis Functions ---

def get_hashes(file_path):
    """Calculates and returns MD5, SHA1, and SHA256 hashes for a file."""
    if not os.path.exists(file_path):
        return None

    hashes = {}
    try:
        with open(file_path, 'rb') as f:
            data = f.read()
            hashes['md5'] = hashlib.md5(data).hexdigest()
            hashes['sha1'] = hashlib.sha1(data).hexdigest()
            hashes['sha256'] = hashlib.sha256(data).hexdigest()
    except Exception as e:
        print(f"{Fore.RED}[!] Error calculating hashes: {e}{Style.RESET_ALL}")
        return None
    return hashes


def calculate_entropy(data):
    """Calculates the Shannon entropy of a given byte string."""
    if not data:
        return 0.0

    entropy = 0.0

    # Calculate frequency of each byte
    byte_counts = [0] * 256
    for byte in data:
        byte_counts[byte] += 1

    # Calculate entropy
    data_size = len(data)
    for count in byte_counts:
        if count > 0:
            probability = float(count) / data_size
            entropy -= probability * math.log(probability, 2)

    return entropy


def get_file_type(file_path):
    """Detects the file type using python-magic (if available), else mimetypes."""
    if not os.path.exists(file_path):
        return "File not found"
    try:
        if HAS_MAGIC:
            return magic.from_file(file_path)
        guess, _ = mimetypes.guess_type(file_path)
        return guess or "Unknown file type"
    except Exception as e:
        return f"Error detecting file type: {e}"


def string_analyzer(file_path):
    """
    Extracts printable strings and checks them against suspicious keywords.
    """
    suspicious_strings = []
    total_strings = 0

    try:
        with open(file_path, 'rb') as f:
            data = f.read()

        # Regex for ASCII and Unicode strings
        ascii_strings = re.findall(b'[ -~]{%d,}' % MIN_STRING_LENGTH, data)
        unicode_strings = re.findall(b'((?:[ -~]\\x00){%d,})' % MIN_STRING_LENGTH, data)

        all_strings = [s.decode('ascii') for s in ascii_strings]
        all_strings += [s.decode('utf-16le') for s in unicode_strings]

        total_strings = len(all_strings)

        for s in all_strings:
            if SUSPICIOUS_PATTERNS_REGEX.search(s):
                suspicious_strings.append(s)

    except Exception as e:
        print(f"{Fore.RED}[!] Error analyzing strings: {e}{Style.RESET_ALL}")

    return total_strings, suspicious_strings


def pe_analyzer(file_path):
    """
    Analyzes the PE header of an executable; returns 'is_pe' and only fills fields when True.
    """
    pe_info = {
        'is_pe': False,
        'file_type_pe': 'Unknown',
        'machine': 'N/A',
        'subsystem': 'N/A',
        'timestamp': 'N/A',
        'entry_point': 'N/A',
        'image_base': 'N/A',
        'number_of_sections': 0,
        'sections': [],
        'suspicious_sections': [],
        'anomalies': [],
        'imports': [],
        'digital_signature': 'No',
        'imphash': 'N/A'
    }

    try:
        pe = pefile.PE(file_path)
        pe_info['is_pe'] = True
        pe_info['file_type_pe'] = 'PE'
        pe_info['subsystem'] = pefile.SUBSYSTEM_TYPE.get(pe.OPTIONAL_HEADER.Subsystem, 'N/A')
        pe_info['machine']   = pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, 'N/A')
        pe_info['entry_point'] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        pe_info['image_base']  = hex(pe.OPTIONAL_HEADER.ImageBase)
        pe_info['number_of_sections'] = len(pe.sections)
        pe_info['imphash'] = getattr(pe, 'get_imphash', lambda: 'N/A')()

        # Timestamp (mark epoch 0 or obviously bogus as suspicious)
        import datetime
        ts = pe.FILE_HEADER.TimeDateStamp
        try:
            timestamp = datetime.datetime.fromtimestamp(ts)
            pe_info['timestamp'] = timestamp.strftime('%Y-%m-%d %H:%M:%S')
            if ts == 0 or ts < 315532800:  # before 1980
                pe_info['anomalies'].append("Suspicious/zero compile timestamp")
        except Exception:
            pe_info['timestamp'] = f"Invalid ({ts})"
            pe_info['anomalies'].append("Invalid compile timestamp")

        # Signature presence (not verification)
        try:
            sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY']]
            if sec_dir and sec_dir.VirtualAddress:
                pe_info['digital_signature'] = 'Yes'
        except Exception:
            pass

        # Sections
        for section in pe.sections:
            name = section.Name.decode('utf-8', 'ignore').strip('\x00')
            va = hex(section.VirtualAddress)
            vs = int(section.Misc_VirtualSize)
            rs = int(section.SizeOfRawData)
            ent = calculate_entropy(section.get_data())

            pe_info['sections'].append({
                'name': name,
                'virtual_address': va,
                'virtual_size': hex(vs),
                'raw_size': hex(rs),
                'entropy': ent
            })

            # anomalies
            if rs == 0:
                pe_info['anomalies'].append(f"Section {name}: zero raw size")
            if vs > rs * 2 and rs != 0:
                pe_info['anomalies'].append(f"Section {name}: virtual >> raw ({vs} vs {rs})")
            if ent > HIGH_ENTROPY_THRESHOLD:
                pe_info['anomalies'].append(f"Section {name}: high entropy ({ent:.2f})")

            # suspicious names (you already had a set)
            if name.lower() in SUSPICIOUS_SECTION_NAMES:
                pe_info['suspicious_sections'].append(name)

        # Imports
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode('utf-8', 'ignore') if entry.dll else 'unknown'
                for imp in entry.imports:
                    if imp.name:
                        pe_info['imports'].append(f"{dll}!{imp.name.decode('utf-8', 'ignore')}")

    except pefile.PEFormatError:
        # Not a PE file; keep is_pe False and do not populate sections/imports
        pe_info['file_type_pe'] = "Not a valid PE"
    except Exception as e:
        print(f"{Fore.RED}[!] Error analyzing PE file: {e}{Style.RESET_ALL}")

    return pe_info



def yara_scanner(file_path):
    """Scans a file with pre-defined YARA rules (suspicious + packers)."""
    yara_matches = []

    rules_text = r"""
    rule UPX_Packed {
      strings: $a = "UPX!"
      condition: $a
    }

    rule Themis_Packed {
      strings: $a = "Themida"
      condition: $a
    }

    rule Aspack_Packed {
      strings: $a = "ASPack"
      condition: $a
    }

    rule ZZ_Suspicious_Autorun_Strings {
      meta: description = "Finds autorun/persistence strings"
      strings:
        $s1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase ascii
        $s2 = "RunOnce" nocase ascii
        $s3 = "schtasks" nocase ascii
      condition:
        2 of ($s*)
    }

    rule ZZ_Suspicious_NetExec_Imports {
      meta: description = "Network + execution API set"
      strings:
        $i1 = "WinHttpOpen" ascii
        $i2 = "InternetOpenA" ascii
        $i3 = "UrlDownloadToFileA" ascii
        $i4 = "CreateProcessA" ascii
      condition:
        2 of ($i*)
    }
    """

    try:
        rules = yara.compile(source=rules_text)
        matches = rules.match(filepath=file_path)
        for match in matches:
            yara_matches.append(match.rule)
    except Exception as e:
        print(f"{Fore.RED}[!] Error running YARA scan: {e}{Style.RESET_ALL}")

    return yara_matches



def check_installer_signatures(file_path):
    """
    Checks for common installer signatures in the file's strings.
    """
    installer_signatures = []
    try:
        with open(file_path, 'rb') as f:
            data = f.read()

        data_str = data.decode('utf-8', 'ignore').lower()

        if 'inno setup' in data_str:
            installer_signatures.append('Inno Setup')
        if 'nsis' in data_str:
            installer_signatures.append('NSIS (Nullsoft Scriptable Install System)')
        if 'winrar' in data_str:
            installer_signatures.append('WinRAR SFX')

    except Exception as e:
        print(f"{Fore.RED}[!] Error checking for installer signatures: {e}{Style.RESET_ALL}")

    return installer_signatures if installer_signatures else ['None detected']


def get_packer_type(yara_matches):
    """Determines the packer type from YARA matches."""
    if 'UPX_Packed' in yara_matches:
        return 'UPX'
    if 'Themis_Packed' in yara_matches:
        return 'Themida'
    if 'Aspack_Packed' in yara_matches:
        return 'ASPack'
    return 'None detected'


def analyze_file(file_path):
    """
    Orchestrates the static analysis of a single file.

    Args:
        file_path (str): The path to the file to be analyzed.

    Returns:
        dict: A comprehensive report of the static analysis.
    """
    if not os.path.exists(file_path):
        return {"exists": False}

    file_hashes = get_hashes(file_path)
    if not file_hashes:
        return {"exists": True, "error": "Failed to generate hashes."}

    try:
        with open(file_path, 'rb') as f:
            file_data = f.read()
            file_size = len(file_data)
            overall_entropy = calculate_entropy(file_data)
    except Exception as e:
        print(f"{Fore.RED}[!] Error reading file: {e}{Style.RESET_ALL}")
        return {"exists": True, "error": f"Failed to read file: {e}"}

    file_type = get_file_type(file_path)
    total_strings, suspicious_strings = string_analyzer(file_path)
    pe_info = pe_analyzer(file_path)
    yara_matches = yara_scanner(file_path)
    installer_signatures = check_installer_signatures(file_path)
    packer_type = get_packer_type(yara_matches)

    # Compile the final report
    analysis_report = {
        'exists': True,
        'hashes': file_hashes,
        'file_type': file_type,
        'file_size': file_size,
        'overall_entropy': overall_entropy,
        'total_strings': total_strings,
        'suspicious_strings': suspicious_strings,
        'pe_header_info': pe_info,
        'suspicious_sections': pe_info.get('suspicious_sections', []),
        'yara_matches': yara_matches,
        'installer_signatures': installer_signatures,
        'packer_type': packer_type,
        'digital_signature': pe_info.get('digital_signature', 'No')
    }

    return analysis_report


if __name__ == '__main__':
    # This block is for testing the function directly.
    # Replace with a valid file path for testing.
    test_file = 'C:\\path\\to\\your\\testfile.exe'  # Use a safe file for testing
    if os.path.exists(test_file):
        report = analyze_file(test_file)
        if report:
            print(json.dumps(report, indent=4))
        else:
            print("Failed to generate report.")
    else:
        print(f"Test file not found at: {test_file}")