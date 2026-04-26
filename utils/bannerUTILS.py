#!/usr/bin/env python3
"""
BANNER UTILS - Utilidades para obtener banners de servicios

¿QUÉ ES BANNER GRABBING?
-------------------------
Banner grabbing es una técnica para obtener información de servicios conectándose
a puertos abiertos y leyendo los banners que envían. Muchos servicios envían
información que puede incluir nombre del servidor, versión, y a veces hostname.

INSTALACIÓN:
------------
No requiere librerías adicionales - usa sockets nativos de Python.

LIMITACIONES:
-------------
- No todos los servicios envían banners
- Algunos servicios requieren autenticación primero
- Firewalls pueden bloquear el banner grabbing
"""

import socket
import re


class BannerUtils:
    """Clase para obtener banners de servicios"""
    
    def __init__(self):
        pass
    
    def grab_banner(self, ip, port, timeout=2):
        """
        Intenta obtener el banner de un servicio
        
        Args:
            ip (str): Dirección IP
            port (int): Puerto a conectar
            timeout (int): Tiempo de espera en segundos
            
        Returns:
            str: Banner del servicio o None
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((str(ip), port))
            
            # Enviar solicitud según el puerto
            if port in [80, 8080, 8000, 8888, 8443]:
                sock.send(b"GET / HTTP/1.1\r\nHost: " + str(ip).encode() + b"\r\n\r\n")
            elif port in [21]:
                pass  # FTP envía banner automáticamente
            elif port in [22]:
                pass  # SSH envía banner automáticamente
            elif port in [23]:
                pass  # Telnet envía banner automáticamente
            elif port in [25]:
                pass  # SMTP envía banner automáticamente
            elif port in [110]:
                pass  # POP3 envía banner automáticamente
            elif port in [143]:
                pass  # IMAP envía banner automáticamente
            
            banner = sock.recv(2048).decode('utf-8', errors='ignore')
            sock.close()
            
            # Extraer información útil del banner
            if banner:
                return self._parse_banner(banner)
                
        except Exception:
            pass
        return None
    
    def _parse_banner(self, banner):
        """Parsea el banner para extraer información útil"""
        lines = banner.split('\n')[:5]  # Primeras 5 líneas
        
        for line in lines:
            line = line.strip()
            # Buscar patrones comunes que pueden indicar hostname
            patterns = [
                r'Server:\s*([^\s]+)',
                r'hostname[=:]\s*([^\s,]+)',
                r'HName[=:]\s*([^\s,]+)',
                r'ssh.*@([^\s]+)',
                r'220.*([a-zA-Z0-9-]+)',
            ]
            
            for pattern in patterns:
                match = re.search(pattern, line, re.IGNORECASE)
                if match:
                    result = match.group(1)
                    # Limpiar resultado
                    result = result.replace('_', '-')
                    if len(result) > 3 and len(result) < 50:
                        return result
        
        # Si no encontramos patrón específico, devolver primeras 50 chars
        return banner[:50]
    
    def get_http_info(self, ip, port=80, timeout=2):
        """
        Obtiene información detallada de un servidor HTTP
        
        Args:
            ip (str): Dirección IP
            port (int): Puerto HTTP
            timeout (int): Tiempo de espera
            
        Returns:
            dict: Información del servidor HTTP
        """
        info = {}
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((str(ip), port))
            
            request = b"GET / HTTP/1.1\r\nHost: " + str(ip).encode() + b"\r\n\r\n"
            sock.send(request)
            
            response = sock.recv(4096).decode('utf-8', errors='ignore')
            sock.close()
            
            lines = response.split('\n')
            for line in lines:
                line = line.strip()
                if line.lower().startswith('server:'):
                    info['server'] = line.split(':', 1)[1].strip()
                elif line.lower().startswith('location:'):
                    info['location'] = line.split(':', 1)[1].strip()
                    
        except Exception:
            pass
        
        return info
    
    def get_ssh_info(self, ip, port=22, timeout=2):
        """
        Obtiene información de un servidor SSH
        
        Args:
            ip (str): Dirección IP
            port (int): Puerto SSH
            timeout (int): Tiempo de espera
            
        Returns:
            str: Banner SSH
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((str(ip), port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()
            
            return banner.strip()
            
        except Exception:
            pass
        return None
