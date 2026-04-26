#!/usr/bin/env python3
"""
Deep Scan - Intenta obtener toda la información posible de un dispositivo específico
"""

import sys
import io
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

import socket
import ssl
import subprocess
import struct
import re
import time
import urllib.request
import urllib.error


def banner_section(title):
    print(f"\n{'='*70}")
    print(f" {title}")
    print('='*70)


def scan_ports_extended(ip, ports=None, timeout=1):
    """Escanea más puertos para identificar servicios"""
    if ports is None:
        ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                 554, 631, 993, 995, 1900, 3389, 5000, 5353, 5357,
                 7676, 8000, 8001, 8008, 8009, 8080, 8443, 8888,
                 9000, 9080, 9100, 9197, 49152, 55000]
    open_ports = []
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            if sock.connect_ex((ip, port)) == 0:
                open_ports.append(port)
            sock.close()
        except Exception:
            pass
    return open_ports


def http_request_paths(ip, port=80):
    """Prueba múltiples paths HTTP comunes para encontrar info"""
    paths = [
        '/',
        '/index.html',
        '/info',
        '/api/info',
        '/device',
        '/device-info',
        '/dms/CurDispInfo',  # Samsung TV
        '/sony/system',  # Sony TV
        '/ms/1.0/',  # Samsung Smart TV
        '/api/v2/',  # Samsung API v2
        '/upnp/control/',
        '/description.xml',
        '/RootDevice.xml',
        '/HNAP1/',
        '/setup.cgi',
        '/cgi-bin/',
        '/status',
        '/system/info',
    ]
    
    found_info = []
    for path in paths:
        try:
            url = f"http://{ip}:{port}{path}"
            req = urllib.request.Request(url, headers={
                'User-Agent': 'Mozilla/5.0',
                'Accept': '*/*'
            })
            with urllib.request.urlopen(req, timeout=2) as response:
                content = response.read(4096).decode('utf-8', errors='ignore')
                headers = dict(response.headers)
                
                if response.status == 200 and len(content) > 50:
                    info = {
                        'path': path,
                        'status': response.status,
                        'server': headers.get('Server', 'Unknown'),
                        'content_type': headers.get('Content-Type', ''),
                        'content_preview': content[:500]
                    }
                    found_info.append(info)
                    print(f"  [{response.status}] {path}")
                    if info['server'] != 'Unknown':
                        print(f"      Server: {info['server']}")
                    
                    # Buscar info útil en el body
                    extract_info_from_body(content)
                    
        except urllib.error.HTTPError as e:
            if e.code in [401, 403]:
                print(f"  [{e.code}] {path} - Auth required (servicio existe)")
        except Exception:
            pass
    
    return found_info


def extract_info_from_body(content):
    """Extrae información útil del body HTML/XML/JSON"""
    patterns = {
        'modelName': r'<modelName>([^<]+)</modelName>',
        'manufacturer': r'<manufacturer>([^<]+)</manufacturer>',
        'friendlyName': r'<friendlyName>([^<]+)</friendlyName>',
        'modelNumber': r'<modelNumber>([^<]+)</modelNumber>',
        'serialNumber': r'<serialNumber>([^<]+)</serialNumber>',
        'deviceType': r'<deviceType>([^<]+)</deviceType>',
        'UDN': r'<UDN>([^<]+)</UDN>',
        'title': r'<title>([^<]+)</title>',
        'DeviceName': r'"DeviceName"\s*:\s*"([^"]+)"',
        'ModelName': r'"ModelName"\s*:\s*"([^"]+)"',
        'name': r'"name"\s*:\s*"([^"]+)"',
        'OS': r'"OS"\s*:\s*"([^"]+)"',
        'version': r'"version"\s*:\s*"([^"]+)"',
    }
    
    for key, pattern in patterns.items():
        matches = re.findall(pattern, content, re.IGNORECASE)
        for match in matches[:2]:
            if match.strip() and len(match) < 100:
                print(f"      >> {key}: {match.strip()}")


def ssdp_discover(ip, timeout=3):
    """Hace una solicitud SSDP M-SEARCH dirigida"""
    print("\nSSDP Discovery (UPnP):")
    
    msg = (
        'M-SEARCH * HTTP/1.1\r\n'
        'HOST: 239.255.255.250:1900\r\n'
        'MAN: "ssdp:discover"\r\n'
        'MX: 2\r\n'
        'ST: ssdp:all\r\n\r\n'
    )
    
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(msg.encode(), (ip, 1900))
        
        responses = []
        start = time.time()
        while time.time() - start < timeout:
            try:
                data, addr = sock.recvfrom(4096)
                if addr[0] == ip:
                    responses.append(data.decode('utf-8', errors='ignore'))
            except socket.timeout:
                break
        sock.close()
        
        for response in responses:
            print("  Respuesta SSDP:")
            for line in response.split('\r\n'):
                if line.startswith(('SERVER:', 'LOCATION:', 'USN:', 'ST:', 'NT:')):
                    print(f"    {line}")
                    
            # Si hay LOCATION, descargar el XML
            location_match = re.search(r'LOCATION:\s*(\S+)', response, re.IGNORECASE)
            if location_match:
                try:
                    url = location_match.group(1)
                    print(f"\n  Descargando descripción UPnP: {url}")
                    with urllib.request.urlopen(url, timeout=3) as r:
                        xml = r.read(8192).decode('utf-8', errors='ignore')
                        extract_info_from_body(xml)
                except Exception as e:
                    print(f"    Error: {e}")
                    
    except Exception as e:
        print(f"  Error SSDP: {e}")


def get_arp_info(ip):
    """Obtiene info de la tabla ARP"""
    try:
        result = subprocess.run(['arp', '-a', ip], capture_output=True, text=True, timeout=3)
        return result.stdout
    except Exception:
        return ""


def nmap_scan(ip):
    """Ejecuta nmap si está disponible"""
    print("\nNmap Service/OS Detection:")
    try:
        result = subprocess.run(
            ['nmap', '-sV', '-O', '--osscan-guess', '-p', '21,22,23,80,443,445,554,8001,8080,8443,9197', str(ip)],
            capture_output=True, text=True, timeout=60
        )
        if result.returncode == 0:
            output = result.stdout
            # Filtrar líneas útiles
            for line in output.split('\n'):
                line = line.strip()
                if any(k in line.lower() for k in ['running', 'os details', 'os cpe', 'service info',
                                                      'aggressive', 'device:', 'mac address']):
                    print(f"  {line}")
                elif re.match(r'^\d+/(tcp|udp)\s+open', line):
                    print(f"  {line}")
        else:
            print(f"  Nmap no disponible o error: {result.stderr[:200]}")
    except FileNotFoundError:
        print("  Nmap no instalado. Instala con: choco install nmap")
    except Exception as e:
        print(f"  Error: {e}")


def get_https_cert(ip, port=443):
    """Obtiene certificado SSL"""
    print("\nSSL Certificate Info:")
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.options |= ssl.OP_LEGACY_SERVER_CONNECT
        except Exception:
            pass
        
        with socket.create_connection((ip, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                cert_bin = ssock.getpeercert(binary_form=True)
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()
                
                print(f"  TLS Version: {version}")
                print(f"  Cipher: {cipher}")
                
                if cert:
                    for item in cert.get('subject', []):
                        print(f"  Subject {item[0][0]}: {item[0][1]}")
                    for item in cert.get('issuer', []):
                        print(f"  Issuer  {item[0][0]}: {item[0][1]}")
                else:
                    # Parse del cert binario
                    if cert_bin:
                        print(f"  Cert binario: {len(cert_bin)} bytes")
                        # Buscar strings ASCII en el cert
                        ascii_strings = re.findall(rb'[A-Za-z][A-Za-z0-9._-]{4,}', cert_bin)
                        unique_strings = list(set(s.decode('ascii') for s in ascii_strings))
                        for s in unique_strings[:20]:
                            print(f"  String: {s}")
    except Exception as e:
        print(f"  Error: {e}")


def deep_scan(ip):
    """Escaneo profundo de un dispositivo"""
    banner_section(f"DEEP SCAN: {ip}")
    
    # 1. ARP info
    print("\nARP Info:")
    arp_info = get_arp_info(ip)
    print(arp_info)
    
    # 2. Escaneo de puertos extendido
    print("\nEscaneando puertos...")
    open_ports = scan_ports_extended(ip)
    print(f"Puertos abiertos: {open_ports}")
    
    # 3. SSDP discovery
    if 1900 in open_ports or True:  # Siempre intentar
        ssdp_discover(ip)
    
    # 4. HTTP paths en cada puerto HTTP
    http_ports = [p for p in open_ports if p in [80, 8000, 8001, 8008, 8080, 9080, 9197, 55000]]
    for port in http_ports:
        print(f"\nHTTP paths en puerto {port}:")
        http_request_paths(ip, port)
    
    # 5. SSL cert si tiene HTTPS
    https_ports = [p for p in open_ports if p in [443, 8443]]
    for port in https_ports:
        get_https_cert(ip, port)
    
    # 6. Nmap
    nmap_scan(ip)
    
    print("\n" + "="*70)
    print(" SCAN COMPLETO")
    print("="*70)


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "192.168.18.146"
    deep_scan(target)
