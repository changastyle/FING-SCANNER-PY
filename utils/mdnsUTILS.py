#!/usr/bin/env python3
"""
MDNS UTILS - Utilidades para detección de hostnames vía mDNS/Bonjour

¿QUÉ ES MDNS?
-------------
mDNS (Multicast DNS) es un protocolo que permite la resolución de nombres de host
en redes locales sin necesidad de un servidor DNS centralizado. Fue desarrollado
por Apple como parte de Bonjour.

¿CÓMO FUNCIONA?
---------------
mDNS usa multicast (224.0.0.251 para IPv4, ff02::fb para IPv6) en el puerto 5353.
Los dispositivos anuncian sus servicios usando nombres con el sufijo .local.

Ejemplos:
- iPhone de Juan.local
- Impresora-HP.local
- Apple-TV.local

INSTALACIÓN:
------------
Python: pip install zeroconf

LIMITACIONES:
-------------
- Requiere librería zeroconf
- Solo funciona en la misma red local
- No todos los dispositivos usan mDNS (principalmente Apple)
- Requiere que el dispositivo tenga el servicio habilitado
"""

import socket
import threading
import time


class MdnsUtils:
    """Clase para obtener hostnames usando mDNS/Bonjour"""
    
    def __init__(self):
        self.zeroconf_available = self.check_zeroconf()
        self.discovered_devices = []
    
    def check_zeroconf(self):
        """Verifica si la librería zeroconf está instalada"""
        try:
            import zeroconf
            return True
        except ImportError:
            return False
    
    def get_hostname(self, ip, timeout=5):
        """
        Obtiene el hostname de una IP usando mDNS
        
        Args:
            ip (str): Dirección IP a consultar
            timeout (int): Tiempo de espera en segundos
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        if not self.zeroconf_available:
            return "Unknown"
        
        try:
            from zeroconf import ServiceBrowser, Zeroconf
            
            hostname = "Unknown"
            found = threading.Event()
            
            def on_service_state_change(zeroconf, service_type, name, state_change):
                nonlocal hostname
                if state_change is not None:
                    # El servicio fue encontrado
                    info = zeroconf.get_service_info(service_type, name)
                    if info and info.addresses:
                        for address in info.addresses:
                            if socket.inet_ntoa(address) == ip:
                                hostname = name.split('.')[0]
                                found.set()
            
            zeroconf = Zeroconf()
            browser = ServiceBrowser(zeroconf, "_http._tcp.local.", on_service_state_change)
            
            # Esperar a encontrar el dispositivo
            found.wait(timeout=timeout)
            
            zeroconf.close()
            return hostname if hostname != "Unknown" else "Unknown"
            
        except Exception:
            return "Unknown"
    
    def discover_devices(self, timeout=10):
        """
        Descubre todos los dispositivos mDNS en la red
        
        Args:
            timeout (int): Tiempo de escaneo en segundos
            
        Returns:
            list: Lista de dispositivos descubiertos
        """
        if not self.zeroconf_available:
            print("⚠ zeroconf no está instalado. Instálalo con: pip install zeroconf")
            return []
        
        try:
            from zeroconf import ServiceBrowser, Zeroconf
            
            devices = []
            
            def on_service_state_change(zeroconf, service_type, name, state_change):
                if state_change is not None:
                    info = zeroconf.get_service_info(service_type, name)
                    if info:
                        device = {
                            "name": name.split('.')[0],
                            "service": service_type,
                            "ip": socket.inet_ntoa(info.addresses[0]) if info.addresses else "Unknown",
                            "port": info.port
                        }
                        devices.append(device)
            
            zeroconf = Zeroconf()
            
            # Buscar servicios comunes
            services = [
                "_http._tcp.local.",
                "_https._tcp.local.",
                "_printer._tcp.local.",
                "_airplay._tcp.local.",
                "_chromecast._tcp.local.",
                "_googlecast._tcp.local.",
                "_raop._tcp.local.",
                "_afpovertcp._tcp.local.",
                "_smb._tcp.local."
            ]
            
            browsers = []
            for service in services:
                browser = ServiceBrowser(zeroconf, service, on_service_state_change)
                browsers.append(browser)
            
            # Esperar a descubrir dispositivos
            time.sleep(timeout)
            
            zeroconf.close()
            
            # Remover duplicados
            unique_devices = []
            seen = set()
            for device in devices:
                key = (device["name"], device["ip"])
                if key not in seen:
                    seen.add(key)
                    unique_devices.append(device)
            
            return unique_devices
            
        except Exception as e:
            print(f"Error descubriendo dispositivos mDNS: {e}")
            return []
    
    def get_hostname_simple(self, ip):
        """
        Método simple para obtener hostname usando socket con .local
        
        Args:
            ip (str): Dirección IP a consultar
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        try:
            # Intentar resolver nombre .local
            hostname = socket.gethostbyaddr(str(ip))[0]
            if hostname.endswith('.local'):
                return hostname[:-6]  # Remover .local
            return hostname
        except Exception:
            return "Unknown"


# Ejemplo de uso
if __name__ == "__main__":
    mdns = MdnsUtils()
    
    # Verificar si zeroconf está instalado
    if mdns.zeroconf_available:
        print("✓ zeroconf está instalado")
        
        # Descubrir dispositivos en la red
        print("\n🔍 Descubriendo dispositivos mDNS en la red...")
        devices = mdns.discover_devices(timeout=5)
        
        if devices:
            print(f"\n📱 Dispositivos encontrados: {len(devices)}")
            for device in devices:
                print(f"  - {device['name']} ({device['ip']}) - {device['service']}")
        else:
            print("No se encontraron dispositivos mDNS")
    else:
        print("✗ zeroconf no está instalado")
        print("Instálalo con: pip install zeroconf")
