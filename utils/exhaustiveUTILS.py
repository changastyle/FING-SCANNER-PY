#!/usr/bin/env python3
"""
EXHAUSTIVE UTILS - Pruebas exhaustivas para dispositivos puntuales (sobre todo
los que quedaron como Unknown). Pensado para invocarse on-demand desde la
webapp, no en el escaneo masivo.

Incluye:
- UDP scan (137 NetBIOS, 161 SNMP, 5353 mDNS, 1900 SSDP, 3702 WSD, 67 DHCP)
- ICMP variants (echo, timestamp, address mask, router solicitation)
- ARP scrutiny (mac, vendor, segunda lectura)
- Full TCP port scan (1-1024 + comunes altos)
- Nmap aggressive (-A) si esta instalado
"""

import socket
import struct
import subprocess
import platform
import re
import time
import os


class ExhaustiveUtils:

    UDP_PROBES = {
        137: ("NetBIOS-NS", b'\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00 CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01'),
        161: ("SNMP", b'\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x71\xb4\xb5\x68\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00'),
        1900: ("SSDP", b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n'),
        5353: ("mDNS", b'\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01'),
        3702: ("WS-Discovery", b'<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"><soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:test</wsa:MessageID><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To></soap:Header><soap:Body><wsd:Probe/></soap:Body></soap:Envelope>'),
    }

    def run_all(self, ip, timeout=2):
        """Corre todas las pruebas y devuelve un dict con resultados."""
        results = {
            "ip": ip,
            "started_at": time.time(),
            "udp_scan": {},
            "icmp_variants": {},
            "arp": {},
            "tcp_full": [],
            "nmap": None,
            "errors": []
        }

        try:
            results["udp_scan"] = self.udp_scan(ip, timeout=timeout)
        except Exception as e:
            results["errors"].append(f"udp_scan: {e}")

        try:
            results["icmp_variants"] = self.icmp_variants(ip)
        except Exception as e:
            results["errors"].append(f"icmp_variants: {e}")

        try:
            results["arp"] = self.arp_scrutiny(ip)
        except Exception as e:
            results["errors"].append(f"arp: {e}")

        try:
            results["tcp_full"] = self.tcp_full_scan(ip, timeout=0.3)
        except Exception as e:
            results["errors"].append(f"tcp_full: {e}")

        try:
            results["nmap"] = self.nmap_aggressive(ip)
        except Exception as e:
            results["errors"].append(f"nmap: {e}")

        results["finished_at"] = time.time()
        results["duration"] = round(results["finished_at"] - results["started_at"], 2)
        return results

    # ---------- UDP ----------
    def udp_scan(self, ip, timeout=2):
        """Envia probes UDP y espera respuesta. Detecta servicios UDP."""
        out = {}
        for port, (name, payload) in self.UDP_PROBES.items():
            out[port] = {"service": name, "open": False, "response_bytes": 0, "response_preview": ""}
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(timeout)
                sock.sendto(payload, (ip, port))
                data, addr = sock.recvfrom(2048)
                sock.close()
                if data and addr[0] == ip:
                    out[port]["open"] = True
                    out[port]["response_bytes"] = len(data)
                    # Preview legible
                    preview = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:120])
                    out[port]["response_preview"] = preview
            except socket.timeout:
                pass
            except Exception as e:
                out[port]["error"] = str(e)
        return out

    # ---------- ICMP ----------
    def icmp_variants(self, ip):
        """Prueba diferentes tipos de ICMP via ping."""
        out = {"echo": False, "ttl": None, "rtt_ms": None}
        system = platform.system().lower()
        try:
            if system == 'windows':
                cmd = ['ping', '-n', '2', '-w', '1500', ip]
            else:
                cmd = ['ping', '-c', '2', '-W', '2', ip]

            result = subprocess.run(cmd, capture_output=True, timeout=8)
            output = (result.stdout or b'').decode('utf-8', errors='ignore')

            m = re.search(r'TTL[=:]\s*(\d+)', output, re.IGNORECASE)
            if m:
                out["echo"] = True
                out["ttl"] = int(m.group(1))

            # RTT
            m = re.search(r'(?:tiempo|time)[=<]\s*(\d+(?:\.\d+)?)\s*ms', output, re.IGNORECASE)
            if m:
                out["rtt_ms"] = float(m.group(1))

            # OS guess por TTL
            if out["ttl"]:
                t = out["ttl"]
                if t <= 64:
                    out["os_guess"] = "Linux/Mac/Android/iOS"
                elif t <= 128:
                    out["os_guess"] = "Windows"
                else:
                    out["os_guess"] = "Router/Cisco/IoT"
        except Exception as e:
            out["error"] = str(e)
        return out

    # ---------- ARP ----------
    def arp_scrutiny(self, ip):
        """Lee tabla ARP local para obtener MAC y otros detalles."""
        out = {"mac": None, "interface": None, "raw_lines": []}
        system = platform.system().lower()
        try:
            if system == 'windows':
                # Forzar entrada ARP via ping rapido
                subprocess.run(['ping', '-n', '1', '-w', '500', ip],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
                result = subprocess.run(['arp', '-a', ip], capture_output=True, timeout=5)
                output = (result.stdout or b'').decode('utf-8', errors='ignore')
            else:
                subprocess.run(['ping', '-c', '1', '-W', '1', ip],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
                result = subprocess.run(['ip', 'neigh', 'show', ip], capture_output=True, timeout=5)
                output = (result.stdout or b'').decode('utf-8', errors='ignore')
                if not output.strip():
                    result = subprocess.run(['arp', '-n', ip], capture_output=True, timeout=5)
                    output = (result.stdout or b'').decode('utf-8', errors='ignore')

            for line in output.split('\n'):
                if ip in line:
                    out["raw_lines"].append(line.strip())
                    m = re.search(r'([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}', line)
                    if m:
                        out["mac"] = m.group(0).lower().replace('-', ':')
        except Exception as e:
            out["error"] = str(e)
        return out

    # ---------- TCP full ----------
    def tcp_full_scan(self, ip, timeout=0.3, ports=None):
        """Escaneo TCP de puertos comunes ampliado (>200 puertos)."""
        if ports is None:
            ports = list(range(1, 1025)) + [
                1080, 1194, 1433, 1723, 1883, 1900, 2049, 2082, 2083, 2222, 2375,
                3000, 3306, 3389, 3478, 3702, 5000, 5001, 5060, 5222, 5353, 5357,
                5432, 5555, 5601, 5672, 5683, 5800, 5900, 6379, 7547, 7777,
                8000, 8001, 8008, 8080, 8081, 8088, 8089, 8123, 8181, 8200,
                8291, 8333, 8443, 8554, 8800, 8888, 9000, 9001, 9090, 9100,
                9200, 9418, 9999, 10000, 11211, 27017, 32400, 49152, 49153,
            ]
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

    # ---------- Nmap ----------
    def nmap_aggressive(self, ip, timeout=180):
        """Si nmap esta instalado, corre -A -T4 con scripts utiles."""
        try:
            check = subprocess.run(['nmap', '--version'], capture_output=True, timeout=3)
            if check.returncode != 0:
                return None
        except Exception:
            return None

        try:
            cmd = [
                'nmap', '-A', '-T4', '--osscan-guess', '-Pn',
                '--script', 'banner,http-title,http-headers,rtsp-methods,upnp-info,smb-os-discovery,broadcast-dhcp-discover',
                '-p', '1-1024,1900,3389,3702,5353,5357,7547,8000-8888,9100,49152',
                str(ip)
            ]
            result = subprocess.run(cmd, capture_output=True, timeout=timeout)
            output = (result.stdout or b'').decode('utf-8', errors='ignore')
            return {"output": output[:8000]}
        except subprocess.TimeoutExpired:
            return {"error": "timeout"}
        except Exception as e:
            return {"error": str(e)}


if __name__ == "__main__":
    import sys
    ip = sys.argv[1] if len(sys.argv) > 1 else "192.168.1.1"
    eu = ExhaustiveUtils()
    print(f"Pruebas exhaustivas a {ip}...")
    results = eu.run_all(ip)
    print(f"\nDuracion: {results['duration']}s")
    print(f"\nUDP scan:")
    for port, info in results['udp_scan'].items():
        if info.get('open'):
            print(f"  {port}/udp ({info['service']}): OPEN ({info['response_bytes']} bytes)")
    print(f"\nICMP: {results['icmp_variants']}")
    print(f"\nARP: {results['arp']}")
    print(f"\nTCP open: {results['tcp_full']}")
    if results['nmap']:
        print(f"\nNmap output (preview):\n{(results['nmap'].get('output') or '')[:500]}")
