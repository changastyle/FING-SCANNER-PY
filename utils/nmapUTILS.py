#!/usr/bin/env python3
"""
NMAP UTILS - Utilidades para detección de hostnames vía Nmap

¿QUÉ ES NMAP?
-------------
Nmap (Network Mapper) es una herramienta de escaneo de red de código abierto que 
descubre hosts y servicios en una red informática. Es muy potente y versátil.

¿CÓMO FUNCIONA?
---------------
Nmap usa varias técnicas para detectar hostnames:
- DNS Reverse Lookup: Consulta el DNS para obtener el nombre de una IP
- OS Detection: Intenta identificar el sistema operativo
- Service Detection: Escanea puertos para identificar servicios
- Scripts NSE (Nmap Scripting Engine): Scripts especializados para detección

INSTALACIÓN:
------------
Windows: Descargar desde https://nmap.org/download.html o usar Chocolatey
        choco install nmap

Linux: sudo apt install nmap (Debian/Ubuntu)
       sudo yum install nmap (RHEL/CentOS)

LIMITACIONES:
-------------
- Requiere instalación adicional
- Más lento que otros métodos
- Puede ser detectado por firewalls/IDS
- Algunos scripts requieren privilegios de administrador
"""

import subprocess
import re
import json


class NmapUtils:
    """Clase para obtener hostnames usando Nmap"""
    
    def __init__(self):
        self.check_nmap_installed()
    
    def check_nmap_installed(self):
        """Verifica si nmap está instalado"""
        try:
            result = subprocess.run(
                ["nmap", "--version"],
                capture_output=True,
                text=True,
                timeout=2
            )
            return result.returncode == 0
        except FileNotFoundError:
            return False
        except Exception:
            return False
    
    def get_hostname(self, ip):
        """
        Obtiene el hostname de una IP usando nmap
        
        Args:
            ip (str): Dirección IP a consultar
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        try:
            # -sn: Ping scan (no escanea puertos)
            # --script=dns-brute: Script para DNS bruteforce
            cmd = ["nmap", "-sn", str(ip)]
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=10
            )
            output = result.stdout
            
            # Buscar hostname en la salida
            # Nmap muestra: Nmap scan report for hostname (IP)
            hostname_pattern = r"Nmap scan report for ([^\s(]+)"
            match = re.search(hostname_pattern, output)
            if match:
                hostname = match.group(1)
                # Si es una IP, no es un hostname
                if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname):
                    return hostname
                    
        except subprocess.TimeoutExpired:
            pass
        except FileNotFoundError:
            pass
        except Exception:
            pass
        
        return "Unknown"
    
    def get_hostname_with_reverse_dns(self, ip):
        """
        Obtiene hostname usando reverse DNS de nmap
        
        Args:
            ip (str): Dirección IP a consultar
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        try:
            cmd = ["nmap", "-R", "-sn", str(ip)]
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=10
            )
            output = result.stdout
            
            # Buscar hostname en la salida con reverse DNS
            hostname_pattern = r"Nmap scan report for ([^\s(]+)"
            match = re.search(hostname_pattern, output)
            if match:
                hostname = match.group(1)
                if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname):
                    return hostname
                    
        except Exception:
            pass
        
        return "Unknown"
    
    def get_detailed_info(self, ip):
        """
        Obtiene información detallada usando nmap
        
        Args:
            ip (str): Dirección IP a consultar
            
        Returns:
            dict: Información detallada del host
        """
        info = {
            "ip": ip,
            "hostname": "Unknown",
            "os": "Unknown",
            "mac": "Unknown",
            "open_ports": [],
            "services": []
        }
        
        try:
            # -O: OS detection
            # -sV: Service version detection
            # --script=dns-brute: DNS bruteforce
            cmd = ["nmap", "-O", "-sV", str(ip)]
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30
            )
            output = result.stdout
            
            # Parsear hostname
            hostname_pattern = r"Nmap scan report for ([^\s(]+)"
            match = re.search(hostname_pattern, output)
            if match:
                hostname = match.group(1)
                if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname):
                    info["hostname"] = hostname
            
            # Parsear MAC address
            mac_pattern = r"MAC Address: ([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})"
            match = re.search(mac_pattern, output)
            if match:
                info["mac"] = match.group(0)
            
            # Parsear OS
            os_pattern = r"OS details: (.+)"
            match = re.search(os_pattern, output)
            if match:
                info["os"] = match.group(1)
            
            # Parsear puertos y servicios
            port_pattern = r"(\d+)/tcp\s+open\s+(\S+)\s+(.+)"
            for match in re.finditer(port_pattern, output):
                info["open_ports"].append(match.group(1))
                info["services"].append({
                    "port": match.group(1),
                    "service": match.group(2),
                    "version": match.group(3)
                })
                
        except subprocess.TimeoutExpired:
            pass
        except FileNotFoundError:
            pass
        except Exception:
            pass
        
        return info
    
    def get_aggressive_info(self, ip, timeout=120):
        """
        Escaneo agresivo con OS/service detection y scripts NSE comunes.
        Más lento pero da MUCHA más info: vendor, modelo, OS, banners.
        """
        info = {
            "ip": ip,
            "hostname": None,
            "os": None,
            "vendor": None,
            "model": None,
            "open_ports": [],
            "services": [],
            "raw_lines": []
        }

        try:
            # -A = OS detection + version + script + traceroute
            # -T4 = timing agresivo
            # --script=banner,http-title,http-headers,rtsp-methods
            cmd = [
                "nmap", "-A", "-T4", "--osscan-guess",
                "--script", "banner,http-title,http-headers,rtsp-methods,upnp-info,smb-os-discovery",
                "-p", "21,22,23,53,80,135,139,443,445,554,631,1883,1900,3389,5000,5353,7547,8000,8001,8008,8080,8443,8554,8888,9000,9100,49152",
                str(ip)
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            output = result.stdout

            # Hostname
            m = re.search(r"Nmap scan report for ([^\s(]+)", output)
            if m:
                cand = m.group(1)
                if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', cand):
                    info["hostname"] = cand

            # OS details
            m = re.search(r"OS details:\s*(.+)", output)
            if m:
                info["os"] = m.group(1).strip()
            else:
                m = re.search(r"Running:\s*(.+)", output)
                if m:
                    info["os"] = m.group(1).strip()
                m = re.search(r"Aggressive OS guesses:\s*([^\n]+)", output)
                if m and not info["os"]:
                    info["os"] = m.group(1).strip()

            # Service Info (a veces tiene vendor/Device)
            m = re.search(r"Service Info:\s*(.+)", output)
            if m:
                svc_info = m.group(1).strip()
                info["raw_lines"].append(f"Service Info: {svc_info}")
                # Buscar Device:
                dm = re.search(r"Device:\s*([^;]+)", svc_info)
                if dm:
                    info["model"] = dm.group(1).strip()
                # Buscar OS:
                om = re.search(r"OS:\s*([^;]+)", svc_info)
                if om and not info["os"]:
                    info["os"] = om.group(1).strip()

            # Puertos abiertos con servicios
            for m in re.finditer(r"(\d+)/tcp\s+open\s+(\S+)(?:\s+(.+))?", output):
                port = m.group(1)
                service = m.group(2)
                version = (m.group(3) or '').strip()
                info["open_ports"].append(port)
                if version:
                    info["services"].append(f"{port}/{service}: {version}")

            # Banners de scripts NSE (líneas con |_)
            for line in output.split('\n'):
                line = line.strip()
                if line.startswith('|_') or line.startswith('| '):
                    # Filtrar líneas útiles
                    if any(k in line.lower() for k in ['banner:', 'title:', 'server:', 'os:', 'product:', 'device:']):
                        info["raw_lines"].append(line[:120])

        except subprocess.TimeoutExpired:
            info["raw_lines"].append("nmap timeout")
        except Exception as e:
            info["raw_lines"].append(f"nmap error: {e}")

        return info

    def scan_network_hostnames(self, network_range):
        """
        Escanea una red completa para obtener hostnames
        
        Args:
            network_range (str): Rango de red (ej: "192.168.1.0/24")
            
        Returns:
            list: Lista de hosts con sus hostnames
        """
        hosts = []
        
        try:
            cmd = ["nmap", "-sn", network_range]
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60
            )
            output = result.stdout
            
            # Parsear todos los hosts encontrados
            for line in output.split('\n'):
                if "Nmap scan report for" in line:
                    # Extraer IP y hostname
                    ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                    hostname_match = re.search(r'for ([^\s(]+)', line)
                    
                    if ip_match:
                        ip = ip_match.group(1)
                        hostname = "Unknown"
                        
                        if hostname_match:
                            hostname_candidate = hostname_match.group(1)
                            if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname_candidate):
                                hostname = hostname_candidate
                        
                        hosts.append({
                            "ip": ip,
                            "hostname": hostname
                        })
                        
        except Exception:
            pass
        
        return hosts


# Ejemplo de uso
if __name__ == "__main__":
    nm = NmapUtils()
    
    # Verificar si nmap está instalado
    if nm.check_nmap_installed():
        print("✓ nmap está instalado")
        
        # Test con una IP de tu red
        test_ip = "192.168.1.1"
        print(f"\nConsultando nmap para {test_ip}...")
        
        hostname = nm.get_hostname(test_ip)
        print(f"Hostname: {hostname}")
        
        detailed = nm.get_detailed_info(test_ip)
        print(f"\nInformación detallada:")
        print(f"  Hostname: {detailed['hostname']}")
        print(f"  OS: {detailed['os']}")
        print(f"  MAC: {detailed['mac']}")
        print(f"  Puertos abiertos: {detailed['open_ports']}")
    else:
        print("✗ nmap no está instalado")
        print("Instálalo con: choco install nmap (Windows)")
        print("             o: sudo apt install nmap (Linux)")
