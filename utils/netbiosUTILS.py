#!/usr/bin/env python3
"""
NETBIOS UTILS - Utilidades para detección de hostnames vía NetBIOS

¿QUÉ ES NETBIOS?
----------------
NetBIOS (Network Basic Input/Output System) es un protocolo de red que permite 
aplicaciones en diferentes computadoras comunicarse dentro de una LAN. Fue desarrollado
por IBM y adoptado por Microsoft para redes Windows.

¿CÓMO FUNCIONA?
----------------
NetBIOS sobre TCP/IP (NetBT) permite que los equipos Windows se registren con un nombre
único (hasta 15 caracteres) en la red local. Estos nombres se pueden consultar usando:
- nbtstat -A <IP> (Windows)
- nmblookup <IP> (Linux/Samba)

Los nombres NetBIOS tienen "sufijos" (hex) que indican el tipo de servicio:
- <00> - Workstation Service
- <03> - Messenger Service
- <20> - File Server Service

LIMITACIONES:
-------------
- Solo funciona en redes Windows
- Requiere permisos de administrador para consultas remotas
- Muchos dispositivos modernos (móviles, IoT) no usan NetBIOS
- Puede estar deshabilitado por seguridad
"""

import subprocess
import platform
import re


class NetBIOSUtils:
    """Clase para obtener hostnames usando NetBIOS"""
    
    def __init__(self):
        self.system = platform.system().lower()
    
    def get_hostname(self, ip):
        """
        Obtiene el hostname de una IP usando NetBIOS
        
        Args:
            ip (str): Dirección IP a consultar
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        if self.system == "windows":
            return self._get_hostname_windows(ip)
        else:
            return self._get_hostname_linux(ip)
    
    def _get_hostname_windows(self, ip):
        """
        Obtiene hostname usando nbtstat en Windows
        
        Comando: nbtstat -A <IP>
        -A: Consulta por dirección IP (modo adaptador)
        """
        try:
            cmd = ["nbtstat", "-A", str(ip)]
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                timeout=3
            )
            output = result.stdout
            
            # Buscar el nombre NetBIOS en la salida
            # El formato es: NOMBRE    <tipo>  Estado
            for line in output.split('\n'):
                if '<UNIQUE>' in line or '<00>' in line:
                    parts = line.split()
                    if parts:
                        name = parts[0].strip()
                        # Ignorar nombres que empiezan con * o están vacíos
                        if name and not name.startswith('*'):
                            return name.upper()
                            
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass
        
        return "Unknown"
    
    def _get_hostname_linux(self, ip):
        """
        Obtiene hostname usando nmblookup en Linux
        
        Comando: nmblookup -A <IP>
        Requiere: Samba tools (sudo apt install samba-common-bin)
        """
        try:
            cmd = ["nmblookup", "-A", str(ip)]
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                timeout=3
            )
            output = result.stdout
            
            # Buscar el nombre en la salida de nmblookup
            for line in output.split('\n'):
                if '<00>' in line:
                    parts = line.split()
                    if parts:
                        name = parts[0].strip()
                        if name and not name.startswith('*'):
                            return name.upper()
                            
        except FileNotFoundError:
            # nmblookup no está instalado
            pass
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass
        
        return "Unknown"
    
    def get_detailed_info(self, ip):
        """
        Obtiene información detallada de NetBIOS incluyendo todos los nombres
        
        Args:
            ip (str): Dirección IP a consultar
            
        Returns:
            dict: Información detallada del host
        """
        info = {
            "ip": ip,
            "hostname": "Unknown",
            "workgroup": "Unknown",
            "mac": "Unknown",
            "services": []
        }
        
        try:
            if self.system == "windows":
                cmd = ["nbtstat", "-A", str(ip)]
            else:
                cmd = ["nmblookup", "-A", str(ip)]
            
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                timeout=3
            )
            output = result.stdout
            
            # Parsear la salida completa
            lines = output.split('\n')
            for line in lines:
                if '<00>' in line:
                    parts = line.split()
                    if parts:
                        name = parts[0].strip()
                        if name and not name.startswith('*'):
                            if info["hostname"] == "Unknown":
                                info["hostname"] = name.upper()
                            info["services"].append({
                                "name": name.upper(),
                                "type": "Workstation"
                            })
                elif '<1E>' in line or '<1C>' in line:
                    parts = line.split()
                    if parts:
                        name = parts[0].strip()
                        if name and not name.startswith('*'):
                            info["workgroup"] = name.upper()
                elif '<20>' in line:
                    parts = line.split()
                    if parts:
                        name = parts[0].strip()
                        if name and not name.startswith('*'):
                            info["services"].append({
                                "name": name.upper(),
                                "type": "File Server"
                            })
                            
        except Exception:
            pass
        
        return info


# Ejemplo de uso
if __name__ == "__main__":
    nb = NetBIOSUtils()
    
    # Test con una IP de tu red
    test_ip = "192.168.1.1"
    print(f"Consultando NetBIOS para {test_ip}...")
    
    hostname = nb.get_hostname(test_ip)
    print(f"Hostname: {hostname}")
    
    detailed = nb.get_detailed_info(test_ip)
    print(f"\nInformación detallada:")
    print(f"  Hostname: {detailed['hostname']}")
    print(f"  Workgroup: {detailed['workgroup']}")
    print(f"  Servicios: {detailed['services']}")
