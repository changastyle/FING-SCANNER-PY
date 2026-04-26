#!/usr/bin/env python3
"""
HTTP Banner Scanner - Escanea dispositivos con puerto 80 abierto para obtener más información
"""

import sys
import io
# Configurar UTF-8 para salida en Windows
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

import socket
import re
import csv
import sys


def grab_http_info(ip, port=80, timeout=3):
    """Obtiene información detallada de un servidor HTTP"""
    info = {
        'ip': ip,
        'port': port,
        'server': 'Unknown',
        'title': 'Unknown',
        'location': 'Unknown',
        'hostname_hint': 'Unknown'
    }
    
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        
        request = f"GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
        sock.send(request.encode())
        
        response = sock.recv(8192).decode('utf-8', errors='ignore')
        sock.close()
        
        # Parsear headers
        headers = response.split('\r\n\r\n')[0]
        body = response[len(headers):] if '\r\n\r\n' in response else ''
        
        for line in headers.split('\n'):
            line = line.strip()
            if line.lower().startswith('server:'):
                info['server'] = line.split(':', 1)[1].strip()
            elif line.lower().startswith('location:'):
                info['location'] = line.split(':', 1)[1].strip()
            elif line.lower().startswith('set-cookie:'):
                # El Set-Cookie puede contener el hostname
                if 'domain=' in line.lower():
                    domain = line.lower().split('domain=')[1].split(';')[0].strip()
                    if domain and len(domain) < 50:
                        info['hostname_hint'] = domain
        
        # Extraer título de la página
        title_match = re.search(r'<title>(.*?)</title>', body, re.IGNORECASE | re.DOTALL)
        if title_match:
            info['title'] = title_match.group(1).strip()[:50]
        
        # Buscar hostname en el body
        hostname_patterns = [
            r'hostname["\']?\s*[:=]\s*["\']?([a-zA-Z0-9-_]+)',
            r'host["\']?\s*[:=]\s*["\']?([a-zA-Z0-9-_]+)',
            r'device["\']?\s*[:=]\s*["\']?([a-zA-Z0-9-_]+)',
        ]
        
        for pattern in hostname_patterns:
            matches = re.findall(pattern, body, re.IGNORECASE)
            for match in matches:
                if len(match) > 3 and len(match) < 50:
                    info['hostname_hint'] = match
                    break
            if info['hostname_hint'] != 'Unknown':
                break
                
    except Exception as e:
        info['error'] = str(e)
    
    return info


def scan_http_devices(csv_file='scan_results.csv'):
    """Lee el CSV y escanea dispositivos con puerto 80/443 abierto"""
    devices_to_scan = []
    
    try:
        with open(csv_file, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                ports = row.get('OpenPorts', '')
                if '80' in ports or '443' in ports:
                    devices_to_scan.append(row['IP'])
    except Exception as e:
        print(f"Error leyendo CSV: {e}")
        return
    
    if not devices_to_scan:
        print("No se encontraron dispositivos con puerto 80/443 abierto")
        return
    
    print(f"Escaneando {len(devices_to_scan)} dispositivos con puertos HTTP abiertos...")
    print("-" * 80)
    
    results = []
    for ip in devices_to_scan:
        # Escanear puerto 80
        info80 = grab_http_info(ip, 80)
        # Escanear puerto 443 si está abierto
        info443 = grab_http_info(ip, 443)
        
        # Usar el que tenga más información
        best_info = info80
        if info443['server'] != 'Unknown' or info443['title'] != 'Unknown':
            best_info = info443
        
        results.append(best_info)
        
        print(f"\n[DEVICE] {ip}")
        print(f"   HTTP (80): Server={info80['server']}, Location={info80['location']}")
        print(f"   HTTPS(443): Server={info443['server']}, Location={info443['location']}")
        print(f"   Best: {best_info['server'] if best_info['server'] != 'Unknown' else 'No info'}")
    
    # Guardar resultados
    with open('http_banners.csv', 'w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['ip', 'port', 'server', 'title', 'location', 'hostname_hint'])
        writer.writeheader()
        writer.writerows(results)
    
    print("\n" + "=" * 80)
    print(f"✅ Resultados guardados en http_banners.csv")
    print("=" * 80)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        scan_http_devices(sys.argv[1])
    else:
        scan_http_devices()
