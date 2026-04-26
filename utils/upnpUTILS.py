#!/usr/bin/env python3
"""
UPNP UTILS - Utilidades para detección de hostnames vía UPnP

¿QUÉ ES UPNP?
-------------
UPnP (Universal Plug and Play) es un protocolo que permite a dispositivos descubrirse
automáticamente en una red. Es usado principalmente por routers, impresoras y
dispositivos IoT.

¿CÓMO FUNCIONA?
---------------
UPnP usa SSDP (Simple Service Discovery Protocol) para descubrir dispositivos.
Los dispositivos envían mensajes multicast (239.255.255.250:1900) anunciando sus servicios.

Los dispositivos UPnP exponen un XML de descripción que incluye:
- Nombre del dispositivo (friendlyName)
- Fabricante
- Modelo
- Ubicación (URL)

INSTALACIÓN:
------------
Python: pip install upnpclient

LIMITACIONES:
-------------
- Requiere librería upnpclient
- Solo dispositivos con UPnP habilitado
- Algunos routers deshabilitan UPnP por seguridad
- No todos los dispositivos soportan UPnP
"""

import socket
import re
import subprocess


class UpnpUtils:
    """Clase para obtener hostnames usando UPnP"""
    
    def __init__(self):
        self.upnpclient_available = self.check_upnpclient()
    
    def check_upnpclient(self):
        """Verifica si la librería upnpclient está instalada"""
        try:
            import upnpclient
            return True
        except ImportError:
            return False
    
    def discover_devices(self, timeout=5):
        """
        Descubre dispositivos UPnP en la red
        
        Args:
            timeout (int): Tiempo de espera en segundos
            
        Returns:
            list: Lista de dispositivos UPnP descubiertos
        """
        if not self.upnpclient_available:
            print("⚠ upnpclient no está instalado. Instálalo con: pip install upnpclient")
            return self._discover_devices_ssdp(timeout)
        
        try:
            import upnpclient
            
            devices = []
            
            # Descubrir dispositivos UPnP
            discovered = upnpclient.discover(timeout=timeout)
            
            for device in discovered:
                devices.append({
                    "name": device.friendly_name,
                    "manufacturer": device.manufacturer,
                    "model": device.model_name,
                    "ip": device.host.split(':')[0] if ':' in device.host else device.host,
                    "location": device.location
                })
            
            return devices
            
        except Exception as e:
            print(f"Error con upnpclient: {e}")
            return self._discover_devices_ssdp(timeout)
    
    def _discover_devices_ssdp(self, timeout=5):
        """
        Descubre dispositivos usando SSDP (método manual)
        
        Args:
            timeout (int): Tiempo de espera en segundos
            
        Returns:
            list: Lista de dispositivos descubiertos
        """
        devices = []
        
        try:
            # Crear socket multicast
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            
            # Unirse al grupo multicast
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('', 1900))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, 
                          socket.inet_aton('239.255.255.250') + socket.inet_aton('0.0.0.0'))
            
            # Enviar mensaje M-SEARCH
            message = (
                'M-SEARCH * HTTP/1.1\r\n'
                'HOST: 239.255.255.250:1900\r\n'
                'MAN: "ssdp:discover"\r\n'
                'MX: 3\r\n'
                'ST: ssdp:all\r\n'
                '\r\n'
            )
            
            sock.sendto(message.encode(), ('239.255.255.250', 1900))
            
            # Recibir respuestas
            end_time = time.time() + timeout
            while time.time() < end_time:
                try:
                    data, addr = sock.recvfrom(1024)
                    response = data.decode('utf-8')
                    
                    # Parsear respuesta
                    device = self._parse_ssdp_response(response, addr[0])
                    if device:
                        devices.append(device)
                        
                except socket.timeout:
                    break
                except Exception:
                    pass
            
            sock.close()
            
        except Exception:
            pass
        
        return devices
    
    def _parse_ssdp_response(self, response, ip):
        """
        Parsea una respuesta SSDP
        
        Args:
            response (str): Respuesta SSDP
            ip (str): IP del dispositivo
            
        Returns:
            dict: Información del dispositivo o None
        """
        device = {
            "ip": ip,
            "name": "Unknown",
            "location": "Unknown",
            "server": "Unknown"
        }
        
        try:
            lines = response.split('\r\n')
            for line in lines:
                if line.startswith('SERVER:'):
                    device["server"] = line.split(':', 1)[1].strip()
                    # Intentar extraer nombre del server
                    if ' ' in device["server"]:
                        device["name"] = device["server"].split()[0]
                elif line.startswith('LOCATION:'):
                    device["location"] = line.split(':', 1)[1].strip()
                elif line.startswith('USN:'):
                    # Unique Service Name
                    usn = line.split(':', 1)[1].strip()
                    if 'uuid:' in usn:
                        device["name"] = usn.split('::')[0].replace('uuid:', '')
                        
        except Exception:
            pass
        
        return device
    
    def get_hostname(self, ip):
        """
        Obtiene el hostname de una IP usando UPnP
        
        Args:
            ip (str): Dirección IP a consultar
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        try:
            if self.upnpclient_available:
                import upnpclient
                device = upnpclient.discover(timeout=2)
                for d in device:
                    if d.host.split(':')[0] == ip:
                        return d.friendly_name
        except Exception:
            pass
        
        return "Unknown"
    
    def get_router_info(self):
        """
        Obtiene información del router vía UPnP
        
        Returns:
            dict: Información del router
        """
        devices = self.discover_devices(timeout=3)
        
        for device in devices:
            # Buscar dispositivos que parezcan routers
            if any(keyword in device.get("name", "").lower() 
                   for keyword in ["router", "gateway", "dsl", "cable"]):
                return device
        
        return {}


# Ejemplo de uso
if __name__ == "__main__":
    upnp = UpnpUtils()
    
    # Verificar si upnpclient está instalado
    if upnp.upnpclient_available:
        print("✓ upnpclient está instalado")
    else:
        print("✗ upnpclient no está instalado")
        print("Instálalo con: pip install upnpclient")
    
    # Descubrir dispositivos
    print("\n🔍 Descubriendo dispositivos UPnP en la red...")
    devices = upnp.discover_devices(timeout=5)
    
    if devices:
        print(f"\n📱 Dispositivos encontrados: {len(devices)}")
        for device in devices:
            print(f"  - {device.get('name', 'Unknown')} ({device.get('ip', 'Unknown')})")
            print(f"    Fabricante: {device.get('manufacturer', 'Unknown')}")
            print(f"    Modelo: {device.get('model', 'Unknown')}")
    else:
        print("No se encontraron dispositivos UPnP")
    
    # Obtener información del router
    print("\n📡 Buscando router...")
    router = upnp.get_router_info()
    if router:
        print(f"Router encontrado: {router.get('name', 'Unknown')}")
