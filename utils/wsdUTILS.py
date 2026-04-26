#!/usr/bin/env python3
"""
WSD UTILS - Utilidades para detección de hostnames vía WSD (Web Services for Devices)

¿QUÉ ES WSD?
-------------
WSD (Web Services for Devices) es un protocolo desarrollado por Microsoft para el
descubrimiento de dispositivos en redes Windows. Es similar a UPnP pero específico
para Windows y más agresivo en el descubrimiento.

¿CÓMO FUNCIONA?
---------------
WSD usa multicast (239.255.255.250 en puerto 3702) para descubrir dispositivos.
Los dispositivos Windows responden con información detallada incluyendo hostname.

INSTALACIÓN:
------------
No requiere librerías adicionales - usa sockets nativos de Python.

LIMITACIONES:
-------------
- Solo funciona en redes con dispositivos Windows
- Requiere que el servicio WSD esté habilitado en los dispositivos
- No funciona en Linux/macOS sin configuración adicional
"""

import socket
import struct
import threading
import time


class WsdUtils:
    """Clase para obtener hostnames usando WSD (Web Services for Devices)"""
    
    def __init__(self):
        self.wsd_available = True
    
    def check_wsd_available(self):
        """Verifica si WSD puede usarse"""
        return True
    
    def get_hostname(self, ip, timeout=2):
        """
        Intenta obtener hostname usando WSD Probe
        
        Args:
            ip (str): Dirección IP a consultar
            timeout (int): Tiempo de espera en segundos
            
        Returns:
            str: Hostname encontrado o "Unknown"
        """
        try:
            # Crear socket UDP multicast
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            
            # Enviar WSD Probe al dispositivo
            probe = self._build_wsd_probe()
            sock.sendto(probe, (str(ip), 3702))
            
            # Esperar respuesta
            try:
                data, addr = sock.recvfrom(1024)
                hostname = self._parse_wsd_response(data)
                if hostname:
                    return hostname
            except socket.timeout:
                pass
            finally:
                sock.close()
                
        except Exception:
            pass
        
        return "Unknown"
    
    def _build_wsd_probe(self):
        """Construye un WSD Probe message"""
        # Mensaje WSD simplificado (SOAP over UDP)
        probe = b"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" 
               xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">
  <soap:Header>
    <wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>
    <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>
    <wsa:MessageID>urn:uuid:12345678-1234-1234-1234-123456789012</wsa:MessageID>
  </soap:Header>
  <soap:Body>
    <Probe xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery">
      <Types xmlns:dp0="http://schemas.xmlsoap.org/ws/2006/02/devprof">dp0:Device</Types>
    </Probe>
  </soap:Body>
</soap:Envelope>"""
        return probe.encode('utf-8')
    
    def _parse_wsd_response(self, data):
        """Parsea la respuesta WSD para extraer el hostname"""
        try:
            response = data.decode('utf-8', errors='ignore')
            
            # Buscar hostname en la respuesta WSD
            # Puede estar en varios campos
            patterns = [
                r'<wsa:EndpointReference>([^<]+)</wsa:EndpointReference>',
                r'<Host>([^<]+)</Host>',
                r'<Hostname>([^<]+)</Hostname>',
                r'uuid:([^<]+)',
            ]
            
            import re
            for pattern in patterns:
                match = re.search(pattern, response)
                if match:
                    hostname = match.group(1)
                    # Limpiar hostname
                    hostname = hostname.replace('urn:', '').replace('uuid:', '')
                    if hostname and len(hostname) > 3:
                        return hostname[:50]
                        
        except Exception:
            pass
        
        return None
    
    def discover_devices(self, timeout=5):
        """
        Descubre todos los dispositivos WSD en la red
        
        Args:
            timeout (int): Tiempo de escaneo en segundos
            
        Returns:
            list: Lista de dispositivos descubiertos
        """
        devices = []
        
        try:
            # Crear socket UDP multicast
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.settimeout(timeout)
            
            # Unirse al grupo multicast
            sock.bind(('239.255.255.250', 3702))
            
            # Enviar Probe
            probe = self._build_wsd_probe()
            sock.sendto(probe, ('239.255.255.250', 3702))
            
            # Recopilar respuestas
            start_time = time.time()
            while time.time() - start_time < timeout:
                try:
                    data, addr = sock.recvfrom(1024)
                    hostname = self._parse_wsd_response(data)
                    if hostname:
                        devices.append({
                            'name': hostname,
                            'ip': addr[0],
                            'port': 3702
                        })
                except socket.timeout:
                    break
                except Exception:
                    pass
                    
            sock.close()
            
        except Exception:
            pass
        
        return devices
