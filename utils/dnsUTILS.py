#!/usr/bin/env python3
"""
DNS UTILS - Utilidades para detección de hostnames vía DNS

¿QUÉ ES DNS?
------------
DNS (Domain Name System) es el sistema que traduce nombres de dominio (como google.com)
a direcciones IP. El DNS Reverse hace lo contrario: traduce IPs a nombres.

¿CÓMO FUNCIONA?
---------------
DNS Reverse Lookup:
1. Se consulta el servidor DNS para la IP
2. El DNS busca un registro PTR (Pointer) para esa IP
3. Si existe, devuelve el nombre de host asociado

Estructura de reverse DNS:
- IP: 192.168.1.1
- Reverse: 1.1.168.192.in-addr.arpa

LIMITACIONES:
-------------
- Requiere que el servidor DNS tenga registros PTR configurados
- En redes domésticas, el router suele ser el DNS y no tiene registros
- Muchos dispositivos no tienen DNS reverse configurado
- Depende del servidor DNS configurado en el sistema
"""

import socket
import subprocess
import platform


class DNSUtils:
    """Clase para obtener hostnames usando DNS"""
    
    def __init__(self):
        self.system = platform.system().lower()
    
    def get_hostname(self, ip):
        """
        Obtiene el hostname de una IP usando DNS Reverse Lookup
        
        Args:
            ip (str): Dirección IP a consultar
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        try:
            # Método 1: socket.gethostbyaddr (Python estándar)
            hostname = socket.gethostbyaddr(str(ip))[0]
            return hostname
        except socket.herror:
            # Error de host no encontrado
            pass
        except socket.gaierror:
            # Error de resolución de dirección
            pass
        except Exception:
            pass
        
        # Método 2: nslookup (Windows) o dig (Linux)
        return self._get_hostname_nslookup(ip)
    
    def _get_hostname_nslookup(self, ip):
        """
        Obtiene hostname usando nslookup/dig
        
        Args:
            ip (str): Dirección IP a consultar
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        try:
            if self.system == "windows":
                cmd = ["nslookup", str(ip)]
            else:
                cmd = ["dig", "-x", str(ip), "+short"]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=3
            )
            output = result.stdout
            
            if self.system == "windows":
                # Parsear salida de nslookup (Windows)
                for line in output.split('\n'):
                    if 'name =' in line.lower():
                        parts = line.split('=')
                        if len(parts) > 1:
                            hostname = parts[1].strip()
                            # Remover punto final si existe
                            if hostname.endswith('.'):
                                hostname = hostname[:-1]
                            return hostname
            else:
                # Parsear salida de dig (Linux)
                hostname = output.strip()
                if hostname and hostname != "NXDOMAIN":
                    # Remover punto final si existe
                    if hostname.endswith('.'):
                        hostname = hostname[:-1]
                    return hostname
                    
        except FileNotFoundError:
            pass
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass
        
        return "Unknown"
    
    def get_dns_server(self):
        """
        Obtiene el servidor DNS configurado en el sistema
        
        Returns:
            str: Dirección IP del servidor DNS
        """
        try:
            if self.system == "windows":
                cmd = ["ipconfig", "/all"]
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=3
                )
                output = result.stdout
                
                # Buscar DNS Servers
                for line in output.split('\n'):
                    if 'DNS Servers' in line:
                        parts = line.split(':')
                        if len(parts) > 1:
                            dns = parts[1].strip()
                            if dns:
                                return dns
            else:
                # Linux: leer /etc/resolv.conf
                with open('/etc/resolv.conf', 'r') as f:
                    for line in f:
                        if line.startswith('nameserver'):
                            dns = line.split()[1]
                            return dns
                            
        except Exception:
            pass
        
        return "Unknown"
    
    def get_multiple_hostnames(self, ips):
        """
        Obtiene hostnames para múltiples IPs
        
        Args:
            ips (list): Lista de direcciones IP
            
        Returns:
            dict: Diccionario {ip: hostname}
        """
        results = {}
        for ip in ips:
            hostname = self.get_hostname(ip)
            results[ip] = hostname
        return results
    
    def check_ptr_record(self, ip):
        """
        Verifica si existe un registro PTR para la IP
        
        Args:
            ip (str): Dirección IP a consultar
            
        Returns:
            bool: True si existe registro PTR, False en caso contrario
        """
        try:
            hostname = socket.gethostbyaddr(str(ip))[0]
            return hostname != "Unknown"
        except Exception:
            return False


# Ejemplo de uso
if __name__ == "__main__":
    dns = DNSUtils()
    
    # Mostrar servidor DNS
    dns_server = dns.get_dns_server()
    print(f"Servidor DNS: {dns_server}")
    
    # Test con una IP de tu red
    test_ip = "192.168.1.1"
    print(f"\nConsultando DNS para {test_ip}...")
    
    hostname = dns.get_hostname(test_ip)
    print(f"Hostname: {hostname}")
    
    # Verificar si tiene registro PTR
    has_ptr = dns.check_ptr_record(test_ip)
    print(f"Tiene registro PTR: {has_ptr}")
    
    # Test con múltiples IPs
    print("\nConsultando múltiples IPs:")
    test_ips = ["192.168.1.1", "192.168.1.2", "192.168.1.3"]
    results = dns.get_multiple_hostnames(test_ips)
    for ip, hostname in results.items():
        print(f"  {ip} -> {hostname}")
