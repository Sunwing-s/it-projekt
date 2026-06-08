
import libusb_package 
import time
import os
import shutil
from pathlib import Path


SUSPICIOUS_EXTENSIONS = {
    '.exe', '.bat', '.cmd', '.com', '.scr', '.vbs', '.js', '.ps1', '.jar',
    '.app', '.deb', '.rpm', '.dmg', '.sh', '.bin', '.elf', '.msi', '.dll',
    '.sys', '.drv', '.pyw', '.pyc', '.pyo',
}


SUSPICIOUS_PATTERNS = [
    'malware', 'virus', 'trojan', 'ransom', 'worm', 'backdoor',
    'payload', 'exploit', 'crack', 'keygen', 'patch'
]


SCRIPT_COMMAND_PATTERNS = [
    '@echo off',
    'cmd.exe',
    'powershell',
    'start ',
    'del ',
    'copy ',
    'move ',
    'reg add',
    'bitsadmin',
    'wscript',
    'cscript',
    'os',
    'subprocess',
]


BENIGN_LOOKING_EXTENSIONS = {
    '.pdf', '.doc', '.docx', '.rtf', '.txt', '.jpg', '.jpeg', '.png', '.gif',
    '.zip', '.rar', '.7z', '.mp3', '.mp4', '.avi', '.csv', '.xls', '.xlsx'
}


DIRECTLY_EXECUTABLE_EXTENSIONS = {
    '.exe', '.bat', '.cmd', '.com', '.scr', '.vbs', '.js', '.ps1', '.py',
    '.sh', '.jar', '.msi', '.dll', '.sys', '.drv', '.pyw', '.pyo', '.pyc'
}


SCRIPT_FILE_EXTENSIONS = {
    '.bat', '.cmd', '.vbs', '.js', '.ps1', '.py', '.sh', '.pyw', '.pyo', '.pyc'
}


DANGEROUS_SIGNATURES = {
    b'MZ': 'Windows executable (EXE/DLL)',
    b'\x7fELF': 'Linux/Unix executable',
    b'\xca\xfe\xba\xbe': 'Java/Mach-O executable',
    b'#!': 'Shell script',
    b'PK\x03\x04': 'ZIP/JAR archive',
    b'Rar!': 'RAR archive',
    b'\x1f\x8b': 'GZIP archive',
}

QUARANTINE_FOLDER_NAME = "QUARANTINE_LOCKED"

def format_file_size(size_bytes): ## filstorlkar
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024*1024):.1f} MB"
    else:
        return f"{size_bytes / (1024*1024*1024):.1f} GB"

def check_file_signatures(file_path):
    threats = []
    try:
        with open(file_path, 'rb') as f:
            header = f.read(4)
            f.seek(0)
            sample = f.read(4096)
            sample_text = sample.decode('utf-8', errors='ignore').lower()

            file_ext = os.path.splitext(file_path)[1].lower()
            suspicious_string = None
            for pattern in SCRIPT_COMMAND_PATTERNS:
                if pattern in sample_text:
                    suspicious_string = pattern
                    break

            if suspicious_string:
                if file_ext in SCRIPT_FILE_EXTENSIONS:
                    threats.append(
                        f"VARNING: scriptfil med farliga kommandon ({file_ext}): innehåller '{suspicious_string.strip()}'"
                    )
                elif file_ext in BENIGN_LOOKING_EXTENSIONS or file_ext not in DIRECTLY_EXECUTABLE_EXTENSIONS:
                    threats.append(
                        f"VARNING: kod i {file_ext or 'ingen extension'}: innehåller '{suspicious_string.strip()}'"
                    )
            
            for sig, desc in DANGEROUS_SIGNATURES.items():
                if header.startswith(sig):
                    threats.append(f"Farlig signatur funnen: {desc}")
                    break
    except:
        pass
    
    return threats

def quarantine_drive(drive_letter, suspicious_files):
    quarantine_log = {}
    quarantine_count = 0
    quarantine_folder = get_quarantine_folder(drive_letter)

    try:
        quarantine_folder.mkdir(parents=True, exist_ok=True)
        lock_quarantine_folder(quarantine_folder)
    except Exception as e:
        print(f"Kunde inte förbereda karantänmappen: {e}")
    
    for idx, file_info in enumerate(suspicious_files, 1):
        file_id = f"QUARANTINED_{idx:04d}"
        file_path = os.path.join(drive_letter, file_info['path'])
        
        try:
            # flytta till mapp
            file_name = os.path.basename(file_path)
            new_name = f"{file_id}_{file_name}"
            new_path = quarantine_folder / new_name
            
            # räkna flytten
            shutil.move(file_path, str(new_path))
            quarantine_count += 1
            

            quarantine_log[file_id] = {
                'original_path': file_info['path'],
                'size': file_info['size'],
                'threats': file_info['threats'],
                'quarantined_path': str(new_path)
            }
        except Exception as e:
            quarantine_log[f"{file_id}_ERROR"] = {
                'original_path': file_info['path'],
                'error': str(e)
            }
    
    return quarantine_log, quarantine_count, str(quarantine_folder)


def get_quarantine_folder(mount_point):
    return Path(mount_point) / QUARANTINE_FOLDER_NAME


def lock_quarantine_folder(folder_path):
    try:
        # dumheter
        os.chmod(folder_path, 0o700)
        for root, dirs, files in os.walk(folder_path):
            for d in dirs:
                os.chmod(os.path.join(root, d), 0o700)
            for f in files:
                os.chmod(os.path.join(root, f), 0o600)
    except Exception as e:
        print(f"Kunde inte sätta rättigheter på karantänmappen: {e}")

def get_usb_devices():
    devices = libusb_package.find(find_all=True)
    device_info = {}
    
    for dev in devices:
        key = f"ID {hex(dev.idVendor)}:{hex(dev.idProduct)}"
        info = {
            "vendor_id": hex(dev.idVendor),
            "product_id": hex(dev.idProduct),
            "bus": dev.bus,
            "address": dev.address,
            "port": dev.port_number if hasattr(dev, 'port_number') else "N/A"
        }
        device_info[key] = info
    return device_info

def get_usb_mount_points():
    mounts = []
    candidate_prefixes = ("/media", "/run/media", "/mnt")
    
    try:
        with open('/proc/mounts', 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                parts = line.split()
                if len(parts) < 2:
                    continue

                source = parts[0]
                mount_point = parts[1].replace('\\040', ' ')

                if not source.startswith('/dev/'):
                    continue
                if not mount_point.startswith(candidate_prefixes):
                    continue
                if os.path.isdir(mount_point):
                    mounts.append(mount_point)
    except Exception:
        pass

    # Fallback: kolla vanliga mount-kataloger direkt.
    if not mounts:
        for base in candidate_prefixes:
            if not os.path.isdir(base):
                continue
            try:
                for entry in os.listdir(base):
                    path = os.path.join(base, entry)
                    if os.path.isdir(path):
                        mounts.append(path)
            except Exception:
                pass

    return sorted(set(mounts))

def check_file_threat_level(file_path):
    threats = []
    file_name = os.path.basename(file_path)
    file_ext = os.path.splitext(file_name)[1].lower()
    
    try:
        file_size = os.path.getsize(file_path)
    except:
        file_size = 0
    

    if file_ext in SUSPICIOUS_EXTENSIONS:
        threats.append(f"Misstänkt filtyp: {file_ext}")

    file_name_lower = file_name.lower()
    for pattern in SUSPICIOUS_PATTERNS:
        if pattern in file_name_lower:
            threats.append(f"Misstänkt filnamn: innehåller '{pattern}'")
            break
    
    # kontrollera för konstiga tecken i filnamn
    if any(ord(c) < 32 or ord(c) > 126 for c in file_name if c not in ' .'):
        threats.append("Filnamn innehåller konstiga tecken")
    
    # stora filer kan vi varna om, 500mb bild är ju inte kul
    if file_size > 500 * 1024 * 1024:  # > 500 MB
        threats.append(f"Mycket stor fil: {format_file_size(file_size)}")
    
    # Kontrollera fil signatur
    sig_threats = check_file_signatures(file_path)
    threats.extend(sig_threats)
    
    
    return threats, file_size

def scan_usb_files(drive_letter, text_function=None):
    print(f"\n  === Skannar filer på {drive_letter} ===")
    
    if text_function:
        text_function(f"Skannar filer på {drive_letter}...")
    
    file_count = 0
    suspicious_count = 0
    total_size = 0
    suspicious_files = []
    all_files = []
    file_types = {}
    script_files = []
    
    try:
        for root, dirs, files in os.walk(drive_letter):
   
            dirs[:] = [d for d in dirs if d not in ['$Recycle.Bin', 'System Volume Information']]
            
            for file_name in files:
                file_path = os.path.join(root, file_name)
                threats, file_size = check_file_threat_level(file_path)
                
                file_count += 1
                total_size += file_size
                
                # Räkna filtyper
                _, ext = os.path.splitext(file_name)
                ext = ext.lower() if ext else 'ingen'
                file_types[ext] = file_types.get(ext, 0) + 1
                
                relative_path = os.path.relpath(file_path, drive_letter)
                size_str = format_file_size(file_size)
                
                # Lägg till all fil info
                all_files.append({
                    'path': relative_path,
                    'size': size_str,
                    'size_bytes': file_size,
                    'threats': threats
                })

                if ext in SCRIPT_FILE_EXTENSIONS:
                    script_files.append({
                        'path': relative_path,
                        'ext': ext,
                        'size': size_str,
                    })
                
                if threats:
                    suspicious_count += 1
                    suspicious_files.append({
                        'path': relative_path,
                        'size': size_str,
                        'threats': threats
                    })
    
    except PermissionError:
        print(f"  ! Tillåtelse nekad: Kunde inte nå vissa filer på {drive_letter}")
        if text_function:
            text_function(f"Tillåtelse nekad på {drive_letter}")
    
    except Exception as e:
        print(f"  ! Fel vid skanning: {e}")
        if text_function:
            text_function(f"Fel vid skanning av {drive_letter}: {e}")
    

    quarantine_log = {}
    quarantine_count = 0
    quarantine_folder = None
    if suspicious_files:
        print(f"\nKarantänerar {suspicious_count} misstänkta filer...")
        quarantine_log, quarantine_count, quarantine_folder = quarantine_drive(drive_letter, suspicious_files)
    

    total_size_str = format_file_size(total_size)
    report = {
        'drive': drive_letter,
        'file_count': file_count,
        'total_size': total_size_str,
        'suspicious_count': suspicious_count,
        'script_files': script_files,
        'quarantine_count': quarantine_count,
        'quarantine_log': quarantine_log,
        'quarantine_folder': quarantine_folder
    }
    
    return report

def print_scan_report(report):

    print(f"\n{'='*70}")
    print(f"SKANNNINGSRAPPORT - {report['drive']}")
    print(f"{'='*70}")
    
    print(f"\nSAMMANFATTNING:")
    print(f"  Filer: {report['file_count']} | Storlek: {report['total_size']} | Misstänkta: {report['suspicious_count']}")

    if report.get('script_files'):
        print(f"\nSKRIPTFILER HITTADES ({len(report['script_files'])}):")
        for script in report['script_files']:
            print(f"  - {script['path']} ({script['size']})")
            print(f"    Typ: {script['ext']}")
    
    if report['suspicious_count'] > 0:
        print(f"\nFILER I KARANTÄN ({report['quarantine_count']}):")

        for file_id, info in sorted(report['quarantine_log'].items()):
            if '_ERROR' not in file_id:
                threats_str = " | ".join(info['threats'][:2])  # Visa första 2 hot
                print(f"  [{file_id}] {os.path.basename(info['original_path'])} ({info['size']})")
                print(f"             → {threats_str}")
    else:
        print(f"\nInga misstänkta filer hittade")
    
    print(f"{'='*70}\n")


def monitor_usb(text_function=None):
    print("- Kollar på USB -")
    print("Avbryt. (Ctrl+C)")
    
    last_devices = get_usb_devices()
    scanned_drives = set()
    

    print("Skannar befintliga enheter...")

    if last_devices:
        print("Anslutna USB-enheter:")
        for dev_id, info in last_devices.items():
            print(f"  {dev_id}  PID: {info.get('product_id')}  CID: {info.get('address')}")

    initial_drives = get_usb_mount_points()
    for drive in initial_drives:
        if drive not in scanned_drives:
            print(f"\n+ Initiala enhet: {drive}")
            report = scan_usb_files(drive, text_function)
            print_scan_report(report)
            scanned_drives.add(drive)
    
    try:
        while True:
            current_devices = get_usb_devices()
            
            
            for dev_id in current_devices: 
                if dev_id not in last_devices:
                    info = current_devices[dev_id]
                    print(f"\n+ Ny enhet: {dev_id}")
                    if text_function is not None:
                        text_function(f"Ny enhet: {info}", delay_ms=0)
                    print(f"  Info : {info}")

                    print(f"  PID: {info.get('product_id')}  CID: {info.get('address')}")
                    

                    usb_drives = get_usb_mount_points()
                    
                    for drive in usb_drives:
                        if drive not in scanned_drives:
                            report = scan_usb_files(drive, text_function)

                            print_scan_report(report)
                            scanned_drives.add(drive)
            
            # Något borta?
            for dev_id in last_devices:
                if dev_id not in current_devices:
                    print(f"\n- Enhet: {dev_id}")

                    scanned_drives.clear()
            
            last_devices = current_devices 
            time.sleep(1)  
            
    except KeyboardInterrupt:
        print("\nAvslutad.")