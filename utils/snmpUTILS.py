#!/usr/bin/env python3
"""
SNMP UTILS - Utilidades para detección de hostnames vía SNMP

¿QUÉ ES SNMP?
-------------
SNMP (Simple Network Management Protocol) es un protocolo para gestionar dispositivos
de red. Permite obtener información de routers, switches, impresoras, servidores, etc.

¿CÓMO FUNCIONA?
---------------
SNMP usa una estructura jerárquica de OIDs (Object Identifiers) para acceder a información.
Los OID para hostname son:
- sysName.0 (1.3.6.1.2.1.1.5.0) - Nombre del sistema
- sysDescr.0 (1.3.6.1.2.1.1.1.0) - Descripción del sistema

Versiones de SNMP:
- SNMPv1/v2c: Usa community string (público por defecto: "public")
- SNMPv3: Usa autenticación y encriptación (más seguro)

INSTALACIÓN:
------------
Python: pip install pysnmp

LIMITACIONES:
-------------
- Requiere librería pysnmp
- Muchos dispositivos tienen SNMP deshabilitado por seguridad
- Community string puede no ser "public"
- SNMPv3 requiere credenciales
- Firewalls pueden bloquear el puerto 161 (UDP)
"""

import subprocess
import re


class SnmpUtils:
    """Clase para obtener hostnames usando SNMP"""
    
    def __init__(self):
        self.pysnmp_available = self.check_pysnmp()
        self.community = "public"  # Community string por defecto
    
    def check_pysnmp(self):
        """Verifica si la librería pysnmp está instalada"""
        try:
            from pysnmp import hlapi
            return True
        except ImportError:
            return False
    
    def get_hostname(self, ip, community="public"):
        """
        Obtiene el hostname de una IP usando SNMP
        
        Args:
            ip (str): Dirección IP a consultar
            community (str): Community string (default: "public")
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        if self.pysnmp_available:
            return self._get_hostname_pysnmp(ip, community)
        else:
            return self._get_hostname_snmpwalk(ip, community)
    
    def _get_hostname_pysnmp(self, ip, community):
        """
        Obtiene hostname usando pysnmp
        
        Args:
            ip (str): Dirección IP a consultar
            community (str): Community string
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        try:
            from pysnmp import hlapi
            
            # OID para sysName
            oid = hlapi.ObjectType(hlapi.ObjectIdentity('1.3.6.1.2.1.1.5.0'))
            
            error_indication, error_status, error_index, var_binds = next(
                hlapi.getCmd(
                    hlapi.SnmpEngine(),
                    hlapi.CommunityData(community),
                    hlapi.UdpTransportTarget((ip, 161), timeout=2, retries=1),
                    hlapi.ContextData(),
                    oid
                )
            )
            
            if error_indication:
                return "Unknown"
            elif error_status:
                return "Unknown"
            else:
                for var_bind in var_binds:
                    return str(var_bind[1])
                    
        except Exception:
            return "Unknown"
    
    def _get_hostname_snmpwalk(self, ip, community):
        """
        Obtiene hostname usando comando snmpwalk
        
        Args:
            ip (str): Dirección IP a consultar
            community (str): Community string
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        try:
            cmd = ["snmpwalk", "-v", "2c", "-c", community, ip, "1.3.6.1.2.1.1.5.0"]
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=5
            )
            output = result.stdout
            
            # Parsear salida
            # Formato: iso.3.6.1.2.1.1.5.0 = STRING: "hostname"
            match = re.search(r'STRING:\s*"([^"]+)"', output)
            if match:
                return match.group(1)
                
        except FileNotFoundError:
            # snmpwalk no está instalado
            pass
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass
        
        return "Unknown"
    
    def get_system_info(self, ip, community="public"):
        """
        Obtiene información completa del sistema via SNMP
        
        Args:
            ip (str): Dirección IP a consultar
            community (str): Community string
            
        Returns:
            dict: Información del sistema
        """
        info = {
            "ip": ip,
            "hostname": "Unknown",
            "description": "Unknown",
            "contact": "Unknown",
            "location": "Unknown",
            "uptime": "Unknown"
        }
        
        if self.pysnmp_available:
            info = self._get_system_info_pysnmp(ip, community, info)
        else:
            info = self._get_system_info_snmpwalk(ip, community, info)
        
        return info
    
    def _get_system_info_pysnmp(self, ip, community, info):
        """
        Obtiene información del sistema usando pysnmp
        """
        try:
            from pysnmp import hlapi
            
            # OIDs para información del sistema
            oids = {
                '1.3.6.1.2.1.1.5.0': 'hostname',
                '1.3.6.1.2.1.1.1.0': 'description',
                '1.3.6.1.2.1.1.4.0': 'contact',
                '1.3.6.1.2.1.1.6.0': 'location',
                '1.3.6.1.2.1.1.3.0': 'uptime'
            }
            
            for oid, key in oids.items():
                try:
                    error_indication, error_status, error_index, var_binds = next(
                        hlapi.getCmd(
                            hlapi.SnmpEngine(),
                            hlapi.CommunityData(community),
                            hlapi.UdpTransportTarget((ip, 161), timeout=2, retries=1),
                            hlapi.ContextData(),
                            hlapi.ObjectType(hlapi.ObjectIdentity(oid))
                        )
                    )
                    
                    if not error_indication and not error_status:
                        for var_bind in var_binds:
                            info[key] = str(var_bind[1])
                            
                except Exception:
                    pass
                    
        except Exception:
            pass
        
        return info
    
    def _get_system_info_snmpwalk(self, ip, community, info):
        """
        Obtiene información del sistema usando snmpwalk
        """
        try:
            # Obtener sysName
            cmd = ["snmpwalk", "-v", "2c", "-c", community, ip, "1.3.6.1.2.1.1.5.0"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            match = re.search(r'STRING:\s*"([^"]+)"', result.stdout)
            if match:
                info["hostname"] = match.group(1)
            
            # Obtener sysDescr
            cmd = ["snmpwalk", "-v", "2c", "-c", community, ip, "1.3.6.1.2.1.1.1.0"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            match = re.search(r'STRING:\s*"([^"]+)"', result.stdout)
            if match:
                info["description"] = match.group(1)
                
        except Exception:
            pass
        
        return info
    
    def scan_network(self, network_range, community="public"):
        """
        Escanea una red buscando dispositivos SNMP
        
        Args:
            network_range (str): Rango de red (ej: "192.168.1.0/24")
            community (str): Community string
            
        Returns:
            list: Lista de dispositivos SNMP encontrados
        """
        # Esta función requiere escanear el rango de red
        # Por simplicidad, devuelve lista vacía
        # Se puede implementar con ping + SNMP query
        return []


# Ejemplo de uso
if __name__ == "__main__":
    snmp = SnmpUtils()
    
    # Verificar si pysnmp está instalado
    if snmp.pysnmp_available:
        print("✓ pysnmp está instalado")
    else:
        print("✗ pysnmp no está instalado")
        print("Instálalo con: pip install pysnmp")
    
    # Test con una IP de tu red
    test_ip = "192.168.1.1"
    print(f"\nConsultando SNMP para {test_ip}...")
    
    hostname = snmp.get_hostname(test_ip)
    print(f"Hostname: {hostname}")
    
    if hostname != "Unknown":
        detailed = snmp.get_system_info(test_ip)
        print(f"\nInformación detallada:")
        print(f"  Hostname: {detailed['hostname']}")
        print(f"  Descripción: {detailed['description']}")
        print(f"  Contacto: {detailed['contact']}")
        print(f"  Ubicación: {detailed['location']}")
