"""
Utils Package - Utilidades para detección de hostnames

Este paquete contiene módulos para obtener nombres de host usando diferentes protocolos y métodos:

- netbiosUTILS: NetBIOS para redes Windows
- nmapUTILS: Nmap para escaneo avanzado
- dnsUTILS: DNS Reverse Lookup
- mdnsUTILS: mDNS/Bonjour para dispositivos Apple
- upnpUTILS: UPnP para routers y dispositivos IoT
- snmpUTILS: SNMP para dispositivos de red
- wsdUTILS: WSD (Web Services for Devices) para Windows
"""

from .netbiosUTILS import NetBIOSUtils
from .nmapUTILS import NmapUtils
from .dnsUTILS import DNSUtils
from .mdnsUTILS import MdnsUtils
from .upnpUTILS import UpnpUtils
from .snmpUTILS import SnmpUtils
from .wsdUTILS import WsdUtils

__all__ = [
    'NetBIOSUtils',
    'NmapUtils',
    'DNSUtils',
    'MdnsUtils',
    'UpnpUtils',
    'SnmpUtils',
    'WsdUtils'
]
