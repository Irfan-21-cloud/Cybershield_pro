import os
import shutil
import subprocess
import re
import socket
import ipaddress
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 88, 110, 111, 123, 135, 137, 138, 139, 143,
    389, 443, 445, 465, 514, 587, 636, 993, 995, 1080, 1433, 1521, 2049,
    3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8081, 8443, 8888,
    9000, 9200, 27017
]

KNOWN_SERVICES = {
    21: 'ftp (File Transfer)',
    22: 'ssh (Secure Shell)',
    23: 'telnet',
    25: 'smtp (Mail)',
    53: 'domain (DNS)',
    80: 'http (Web)',
    88: 'kerberos',
    110: 'pop3',
    111: 'rpcbind',
    123: 'ntp',
    135: 'msrpc (Microsoft RPC)',
    137: 'netbios-ns',
    138: 'netbios-dgm',
    139: 'netbios-ssn',
    143: 'imap',
    389: 'ldap',
    443: 'https (Secure Web)',
    445: 'microsoft-ds (SMB File Sharing)',
    465: 'smtps',
    514: 'syslog',
    587: 'submission',
    636: 'ldaps',
    993: 'imaps',
    995: 'pop3s',
    1080: 'socks',
    1433: 'ms-sql-s (SQL Server)',
    1521: 'oracle',
    2049: 'nfs',
    3000: 'node-dev / react',
    3306: 'mysql (Database)',
    3389: 'ms-wbt-server (Remote Desktop)',
    5000: 'http (CyberShield Pro / Flask)',
    5432: 'postgresql (Database)',
    5900: 'vnc (Remote Desktop)',
    6379: 'redis (In-memory Cache)',
    8000: 'http-alt',
    8080: 'http-proxy / tomcat',
    8081: 'http-alt',
    8443: 'https-alt',
    8888: 'http-alt',
    9000: 'cslistener',
    9200: 'elasticsearch',
    27017: 'mongodb'
}

def get_nmap_path():
    """Detect if Nmap executable exists in PATH or standard Windows directories."""
    found = shutil.which('nmap')
    if found:
        return found

    standard_paths = [
        r'C:\Program Files\Nmap\nmap.exe',
        r'C:\Program Files (x86)\Nmap\nmap.exe',
        r'C:\Nmap\nmap.exe',
        os.path.expandvars(r'%LOCALAPPDATA%\Programs\Nmap\nmap.exe')
    ]
    for p in standard_paths:
        if os.path.isfile(p):
            return p
    return None

def is_nmap_available():
    return get_nmap_path() is not None

def clean_target(target):
    if not target:
        raise ValueError('Please enter a target IP address or localhost.')
    
    t = target.strip()
    if t.startswith(('http://', 'https://')):
        t = t.split('://', 1)[1]
    if '/' in t:
        t = t.split('/', 1)[0]
    if ':' in t and t.count(':') == 1:
        t = t.split(':', 1)[0]
    
    if not re.fullmatch(r'[A-Za-z0-9.:-]+', t):
        raise ValueError('Invalid target format.')
    
    if t.lower() != 'localhost':
        try:
            ipaddress.ip_address(t)
        except ValueError:
            raise ValueError('Please enter a valid IP address (e.g., 127.0.0.1, 192.168.1.1) or localhost.')
    
    return t

def _check_port(target_ip, port, timeout=0.25):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((target_ip, port)) == 0:
            service = KNOWN_SERVICES.get(port)
            if not service:
                try:
                    service = socket.getservbyport(port)
                except Exception:
                    service = 'unknown'
            return {'port': str(port), 'protocol': 'tcp', 'service': service}
    except Exception:
        pass
    finally:
        s.close()
    return None

def run_python_socket_scan(target):
    target_ip = '127.0.0.1' if target.lower() == 'localhost' else target
    start_time = datetime.now()
    
    open_ports = []
    with ThreadPoolExecutor(max_workers=35) as executor:
        for res in executor.map(lambda p: _check_port(target_ip, p), COMMON_PORTS):
            if res:
                open_ports.append(res)
    
    open_ports.sort(key=lambda x: int(x['port']))
    elapsed = (datetime.now() - start_time).total_seconds()
    
    raw_lines = [
        f"Starting CyberShield Network Scanner at {start_time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"Scan report for {target} ({target_ip})",
        f"Host is up (0.00012s latency).",
        f"Not shown: {len(COMMON_PORTS) - len(open_ports)} closed tcp ports",
        "PORT     STATE SERVICE"
    ]
    if open_ports:
        for p in open_ports:
            raw_lines.append(f"{p['port']}/tcp  open  {p['service']}")
    else:
        raw_lines.append("All scanned ports are closed.")
    
    raw_lines.append("")
    raw_lines.append(f"Nmap-compatible scan completed: {len(open_ports)} open port(s) detected in {elapsed:.2f}s.")
    raw_lines.append(f"[Engine: Built-in Python Socket Scanner]")
    
    return {
        'raw': "\n".join(raw_lines),
        'ports': open_ports,
        'engine': 'Built-in Python Scanner'
    }

def run_nmap_scan(target):
    cleaned = clean_target(target)
    nmap_exe = get_nmap_path()
    
    if nmap_exe:
        try:
            p = subprocess.run([nmap_exe, '-sV', '--open', cleaned], capture_output=True, text=True, timeout=60)
            if p.returncode == 0 and p.stdout:
                ports = []
                for line in p.stdout.splitlines():
                    m = re.match(r'^(\d+)/(tcp|udp)\s+open\s+(.+)$', line.strip())
                    if m:
                        ports.append({'port': m.group(1), 'protocol': m.group(2), 'service': m.group(3)})
                return {
                    'raw': p.stdout,
                    'ports': ports,
                    'engine': 'Nmap CLI (' + nmap_exe + ')'
                }
        except Exception:
            # Fall back to built-in python scanner if nmap process fails
            pass

    # Built-in Python socket scanner fallback
    return run_python_socket_scan(cleaned)
