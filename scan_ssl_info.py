#!/usr/bin/env python3
"""
SSL Certificate Scanner - Obtiene información de certificados SSL para identificar dispositivos
"""

import sys
import io
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

import socket
import ssl
import csv


def get_ssl_cert_info(ip, port=443, timeout=5):
    """Obtiene información del certificado SSL"""
    info = {
        'ip': ip,
        'port': port,
        'subject': 'Unknown',
        'issuer': 'Unknown',
        'common_name': 'Unknown',
        'san': []
    }
    
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        # Permitir renegociación insegura para dispositivos antiguos
        context.options |= ssl.OP_LEGACY_SERVER_CONNECT
        
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert()
                
                # Extraer Common Name del subject
                for item in cert.get('subject', []):
                    if item[0][0] == 'commonName':
                        info['common_name'] = item[0][1]
                        break
                
                # Extraer issuer
                issuer_items = cert.get('issuer', [])
                if issuer_items:
                    issuer_parts = []
                    for item in issuer_items:
                        issuer_parts.append(f"{item[0][0]}={item[0][1]}")
                    info['issuer'] = ', '.join(issuer_parts[:3])
                
                # Extraer Subject Alternative Names
                san = cert.get('subjectAltName', [])
                if san:
                    info['san'] = san
                
                # Extraer subject completo
                subject_items = cert.get('subject', [])
                if subject_items:
                    subject_parts = []
                    for item in subject_items:
                        subject_parts.append(f"{item[0][0]}={item[0][1]}")
                    info['subject'] = ', '.join(subject_parts[:3])
                    
    except Exception as e:
        info['subject'] = f"Error: {str(e)}"
    
    return info


def scan_ssl_devices(csv_file='scan_results.csv'):
    """Escanea dispositivos con puerto 443 abierto"""
    devices_to_scan = []
    
    try:
        with open(csv_file, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                ports = row.get('OpenPorts', '')
                # Buscar 443 en la lista de puertos separados por comas
                port_list = ports.split(',') if ports else []
                if '443' in port_list:
                    devices_to_scan.append(row['IP'])
                    print(f"DEBUG: Found 443 in {row['IP']}: ports={ports}, list={port_list}")
    except Exception as e:
        print(f"Error leyendo CSV: {e}")
        return
    
    if not devices_to_scan:
        print("No se encontraron dispositivos con puerto 443 abierto")
        return
    
    print(f"Escaneando {len(devices_to_scan)} dispositivos con puerto 443 abierto...")
    print("-" * 80)
    
    results = []
    for ip in devices_to_scan:
        info = get_ssl_cert_info(ip)
        results.append(info)
        
        print(f"\n[DEVICE] {ip}")
        print(f"   Common Name: {info['common_name']}")
        print(f"   Subject: {info['subject']}")
        print(f"   Issuer: {info['issuer']}")
        if info['san']:
            print(f"   SAN: {info['san'][:3]}")
        if 'error' in info:
            print(f"   Error: {info['error']}")
    
    # Guardar resultados
    with open('ssl_certs.csv', 'w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['ip', 'port', 'subject', 'issuer', 'common_name', 'san'])
        writer.writeheader()
        writer.writerows(results)
    
    print("\n" + "=" * 80)
    print(f"[SAVE] Resultados guardados en ssl_certs.csv")
    print("=" * 80)


if __name__ == "__main__":
    # Escanear IPs específicas que sabemos tienen HTTPS
    targets = ['192.168.18.146', '192.168.18.49', '192.168.18.60', '192.168.18.129', '192.168.18.253']
    
    print(f"Escaneando {len(targets)} dispositivos con puerto 443 abierto...")
    print("-" * 80)
    
    results = []
    for ip in targets:
        info = get_ssl_cert_info(ip)
        results.append(info)
        
        print(f"\n[DEVICE] {ip}")
        print(f"   Common Name: {info['common_name']}")
        print(f"   Subject: {info['subject']}")
        print(f"   Issuer: {info['issuer']}")
        if info['san']:
            print(f"   SAN: {info['san'][:3]}")
        if 'error' in info:
            print(f"   Error: {info['error']}")
    
    # Guardar resultados
    with open('ssl_certs.csv', 'w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['ip', 'port', 'subject', 'issuer', 'common_name', 'san'])
        writer.writeheader()
        writer.writerows(results)
    
    print("\n" + "=" * 80)
    print(f"[SAVE] Resultados guardados en ssl_certs.csv")
    print("=" * 80)
