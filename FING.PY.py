#!/usr/bin/env python3
"""
FING-PC - Network Scanner
Similar a Fing para Android, escanea la red local y muestra los hosts activos.
Compatible con Windows y Linux.
"""

import sys
import io
# Configurar UTF-8 para salida en Windows
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

import socket
import subprocess
import platform
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from ipaddress import ip_network, ip_address
import re

# Importar utils
from utils.netbiosUTILS import NetBIOSUtils
from utils.dnsUTILS import DNSUtils
from utils.vendorUTILS import VendorUtils

# Imports opcionales (no críticos)
try:
    from utils.mdnsUTILS import MdnsUtils
    MDNS_AVAILABLE = True
except Exception:
    MDNS_AVAILABLE = False

try:
    from utils.nmapUTILS import NmapUtils
    NMAP_AVAILABLE = True
except Exception:
    NMAP_AVAILABLE = False

try:
    from utils.upnpUTILS import UpnpUtils
    UPNP_AVAILABLE = True
except Exception:
    UPNP_AVAILABLE = False

try:
    from utils.snmpUTILS import SnmpUtils
    SNMP_AVAILABLE = True
except Exception:
    SNMP_AVAILABLE = False

try:
    from utils.wsdUTILS import WsdUtils
    WSD_AVAILABLE = True
except Exception:
    WSD_AVAILABLE = False

try:
    from utils.deepUTILS import DeepUtils
    DEEP_AVAILABLE = True
except Exception:
    DEEP_AVAILABLE = False

try:
    from utils.dbUTILS import DBUtils
    DB_AVAILABLE = True
except Exception:
    DB_AVAILABLE = False

try:
    from utils.classifyUTILS import classify as classify_device
    CLASSIFY_AVAILABLE = True
except Exception:
    CLASSIFY_AVAILABLE = False


class NetworkScanner:
    def __init__(self):
        self.system = platform.system().lower()
        self.local_ip = self.get_local_ip()
        self.local_mac = self.get_local_mac()
        self.network = self.get_network_range()
        self.gateway_ip = self.get_default_gateway()
        self.active_hosts = []

        # Inicializar utilidades
        self.netbios = NetBIOSUtils()
        self.dns = DNSUtils()
        self.vendor = VendorUtils()
        self.mdns = MdnsUtils() if MDNS_AVAILABLE else None
        self.nmap = NmapUtils() if NMAP_AVAILABLE else None
        self.nmap_ok = self.nmap.check_nmap_installed() if self.nmap else False
        self.upnp = UpnpUtils() if UPNP_AVAILABLE else None
        self.snmp = SnmpUtils() if SNMP_AVAILABLE else None
        self.wsd = WsdUtils() if WSD_AVAILABLE else None
        self.deep = DeepUtils() if DEEP_AVAILABLE else None
        self.db = DBUtils() if DB_AVAILABLE else None

        # Pre-poblar tabla ARP enviando ping a broadcast (acelera el escaneo)
        self._prime_arp_table()

    def get_local_mac(self):
        """Obtiene la MAC address local"""
        try:
            mac = uuid.getnode()
            mac_str = ':'.join(('%012x' % mac)[i:i+2] for i in range(0, 12, 2))
            return mac_str
        except Exception:
            return "Unknown"

    def _prime_arp_table(self):
        """Hace ping a broadcast para llenar la tabla ARP antes del escaneo"""
        try:
            broadcast = str(self.network.broadcast_address)
            if self.system == "windows":
                subprocess.run(
                    ["ping", "-n", "1", "-w", "500", broadcast],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=2
                )
        except Exception:
            pass

    def get_default_gateway(self):
        """Obtiene la IP del gateway por defecto"""
        try:
            if self.system == "windows":
                result = subprocess.run(
                    ["powershell", "-Command",
                     "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -First 1).NextHop"],
                    capture_output=True, text=True, timeout=5
                )
                gw = result.stdout.strip()
                if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', gw):
                    return gw

                # Fallback: ipconfig
                result = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=5)
                m = re.search(r'(?:Default Gateway|Puerta de enlace[^:]*)\.+:\s*(\d+\.\d+\.\d+\.\d+)',
                              result.stdout)
                if m:
                    return m.group(1)
            else:
                result = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=5)
                m = re.search(r'default via (\d+\.\d+\.\d+\.\d+)', result.stdout)
                if m:
                    return m.group(1)
        except Exception:
            pass
        return None

    def get_local_ip(self):
        """Obtiene la dirección IP local de la interfaz activa"""
        try:
            # Crear socket para conectar a un servidor externo
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2)
            # No necesitamos conectar realmente, solo para determinar la interfaz
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            return local_ip
        except Exception:
            return "127.0.0.1"

    def get_network_range(self):
        """Calcula el rango de red basado en la IP local"""
        try:
            # Asumir máscara /24 para redes domésticas comunes
            # Se puede mejorar para detectar la máscara real
            ip_parts = self.local_ip.split(".")
            network_ip = f"{'.'.join(ip_parts[:3])}.0/24"
            return ip_network(network_ip, strict=False)
        except Exception:
            return ip_network("192.168.1.0/24")

    def ping_host(self, ip):
        """Hace ping a un host y devuelve True si responde"""
        try:
            if self.system == "windows":
                # Windows: ping -n 1 -w 1000
                cmd = ["ping", "-n", "1", "-w", "1000", str(ip)]
            else:
                # Linux: ping -c 1 -W 1
                cmd = ["ping", "-c", "1", "-W", "1", str(ip)]
            
            result = subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2
            )
            return result.returncode == 0
        except Exception:
            return False

    def get_mac_address(self, ip):
        """Intenta obtener la dirección MAC usando ARP"""
        # Si es nuestra propia IP, devolver la MAC local
        if str(ip) == self.local_ip:
            return self.local_mac

        try:
            if self.system == "windows":
                cmd = ["arp", "-a", str(ip)]
            else:
                cmd = ["arp", "-n", str(ip)]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
            output = result.stdout
            
            # Buscar dirección MAC en el output
            mac_pattern = r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})"
            match = re.search(mac_pattern, output)
            if match:
                return match.group(0)
        except Exception:
            pass
        return "Unknown"

    def get_hostname(self, ip):
        """Intenta obtener el hostname usando múltiples métodos en cascada"""
        # Si es nuestro propio host, usar el hostname del sistema
        if str(ip) == self.local_ip or str(ip) == "127.0.0.1":
            try:
                local_hostname = socket.gethostname()
                # También intentar obtener el FQDN
                try:
                    local_hostname = socket.getfqdn()
                except Exception:
                    pass
                return local_hostname
            except Exception:
                pass

        # Método 1: DNS Reverse (rápido)
        hostname = self.dns.get_hostname(ip)
        if hostname != "Unknown":
            return self._clean_hostname(hostname)

        # Método 2: NetBIOS (eficaz para Windows)
        hostname = self.netbios.get_hostname(ip)
        if hostname != "Unknown":
            return self._clean_hostname(hostname)

        # Método 3: mDNS/Bonjour (Apple, impresoras) - método simple
        if self.mdns and self.mdns.zeroconf_available:
            hostname = self.mdns.get_hostname_simple(ip)
            if hostname != "Unknown":
                return self._clean_hostname(hostname)

        # Método 4: UPnP (routers, dispositivos IoT)
        if self.upnp:
            try:
                hostname = self.upnp.get_hostname(ip)
                if hostname != "Unknown":
                    return self._clean_hostname(hostname)
            except Exception:
                pass

        # Método 5: SNMP (switches, routers, impresoras)
        if self.snmp:
            try:
                hostname = self.snmp.get_hostname(ip)
                if hostname != "Unknown":
                    return self._clean_hostname(hostname)
            except Exception:
                pass

        # Método 6: WSD (Web Services for Devices) - Windows
        if self.wsd:
            try:
                hostname = self.wsd.get_hostname(ip)
                if hostname != "Unknown":
                    return self._clean_hostname(hostname)
            except Exception:
                pass

        # Método 7: nmap (si está instalado)
        if self.nmap_ok:
            hostname = self.nmap.get_hostname(ip)
            if hostname != "Unknown":
                return self._clean_hostname(hostname)

        return "Unknown"

    def _clean_hostname(self, hostname):
        """Limpia el hostname removiendo sufijos comunes"""
        if not hostname:
            return "Unknown"
        # Remover sufijos comunes
        for suffix in ['.local', '.lan', '.home', '.localdomain']:
            if hostname.lower().endswith(suffix):
                hostname = hostname[:-len(suffix)]
        return hostname

    def scan_ports(self, ip, ports=None, timeout=0.5):
        """Escanea puertos comunes en un host"""
        if ports is None:
            ports = [21, 22, 23, 53, 80, 135, 139, 443, 445,
                     554, 631, 1883, 1900, 3389, 5353, 5357,
                     7547, 8000, 8001, 8008, 8080, 8443, 8554,
                     8888, 9000, 9100, 49152]
        
        open_ports = []
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((str(ip), port))
                if result == 0:
                    open_ports.append(port)
                sock.close()
            except Exception:
                pass
        return open_ports

    def get_service_name(self, port):
        """Obtiene el nombre del servicio por puerto"""
        port_services = {
            21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS",
            80: "HTTP", 135: "RPC", 139: "NetBIOS", 443: "HTTPS",
            445: "SMB", 554: "RTSP", 631: "IPP", 1883: "MQTT",
            1900: "UPnP", 3389: "RDP", 5353: "mDNS", 5357: "WSD",
            7547: "TR-069", 8000: "HTTP-alt", 8001: "HTTP-alt",
            8008: "HTTP-alt", 8080: "HTTP-alt", 8443: "HTTPS-alt",
            8554: "RTSP-alt", 8888: "HTTP-alt", 9000: "HTTP-alt",
            9100: "JetDirect/Print", 49152: "UPnP-alt"
        }
        return port_services.get(port, str(port))

    def get_service_name_with_port(self, port):
        """Obtiene el nombre del servicio con el número de puerto"""
        service = self.get_service_name(port)
        return f"{service}({port})"

    def scan_host(self, ip):
        """Escanea un host individual"""
        if self.ping_host(ip):
            mac = self.get_mac_address(ip)
            hostname = self.get_hostname(ip)
            vendor = self.vendor.get_vendor(mac)
            device_type = self.vendor.get_device_type(mac, vendor)
            open_ports = self.scan_ports(ip)

            is_gateway = self.gateway_ip and str(ip) == self.gateway_ip

            host = {
                "ip": str(ip),
                "mac": mac,
                "hostname": hostname,
                "vendor": vendor,
                "device_type": device_type,
                "open_ports": open_ports,
                "status": "active",
                "is_gateway": is_gateway,
            }

            # Si es el gateway, marcarlo como Router
            if is_gateway:
                host['model'] = 'Router/Gateway'
                if hostname == 'Unknown':
                    host['hostname'] = 'Router'

            return host
        return None

    def scan_network(self, max_threads=50):
        """Escanea toda la red usando multithreading"""
        print(f"[SCAN] Escaneando red: {self.network}")
        print(f"[INFO] Tu IP local: {self.local_ip}")
        print(f"[INFO] Tu MAC local: {self.local_mac}")
        print(f"[INFO] Gateway:     {self.gateway_ip or 'no detectado'}")
        print(f"[INFO] Sistema: {self.system}")
        print(f"🔧 nmap:  {'\033[92m✓ disponible\033[0m' if self.nmap_ok else '\033[91m✗ no instalado\033[0m'}")
        print(f"🔧 mDNS:  {'\033[92m✓ disponible\033[0m' if self.mdns and self.mdns.zeroconf_available else '\033[91m✗ no instalado\033[0m'}")
        print(f"🔧 UPnP:  {'\033[92m✓ disponible\033[0m' if self.upnp else '\033[91m✗ no instalado\033[0m'}")
        print(f"🔧 SNMP:  {'\033[92m✓ disponible\033[0m' if self.snmp else '\033[91m✗ no instalado\033[0m'}")
        print(f"🔧 WSD:   {'\033[92m✓ disponible\033[0m' if self.wsd else '\033[91m✗ no instalado\033[0m'}")
        print("-" * 60)
        
        hosts_to_scan = list(self.network.hosts())
        total_hosts = len(hosts_to_scan)
        
        print(f"Escaneando {total_hosts} hosts...")
        print("Esto puede tomar unos segundos...\n")
        print("=" * 60)
        print("           >>> ESCANEO LIGERO EN PROGRESO <<<")
        print("=" * 60)
        print("[", end="")
        for _ in range(50):
            print("-", end="", flush=True)
        print("] 0%", end="\r")

        start_time = time.time()

        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = {executor.submit(self.scan_host, ip): ip for ip in hosts_to_scan}

            device_count = 0
            for i, future in enumerate(as_completed(futures), 1):
                result = future.result()
                if result:
                    device_count += 1
                    self.active_hosts.append(result)

                    # Formatear puertos
                    ports_str = ", ".join([self.get_service_name_with_port(p) for p in result['open_ports']]) if result['open_ports'] else "None"

                    # Nuevo formato: # - Hostname - IP - PORTS - MAC
                    print(f"{device_count} - {result['hostname']:<20} - {result['ip']:<15} - PORTS: [{ports_str}] - {result['mac']}")
                else:
                    # Actualizar barra de progreso
                    progress = (i / total_hosts) * 100
                    filled = int(progress / 2)
                    bar = "[" + "=" * filled + "-" * (50 - filled) + "]"
                    print(f"{bar} {progress:.1f}%", end="\r", flush=True)

        # Barra de progreso completa
        print("[", end="")
        for _ in range(50):
            print("=", end="", flush=True)
        print("] 100%", flush=True)
        
        elapsed_time = time.time() - start_time
        
        # Ordenar por IP
        self.active_hosts.sort(key=lambda h: tuple(int(p) for p in h['ip'].split('.')))
        
        print("\n" + "=" * 60)
        print(f"[DONE] Escaneo completado en {elapsed_time:.2f} segundos")
        print(f"[STAT] Hosts activos encontrados: {len(self.active_hosts)}")
        print("=" * 60)
        
        return self.active_hosts

    def print_results(self):
        """Imprime los resultados en formato tabular"""
        if not self.active_hosts:
            print("[X] No se encontraron hosts activos en la red.")
            return

        print("\n[LIST] RESULTADOS DETALLADOS:")
        print("-" * 170)
        print(f"{'#':<3} {'Hostname':<20} {'IP':<16} {'MAC':<20} {'Vendor':<20} {'OS':<20} {'Model':<25} {'Open Ports':<25}")
        print("-" * 170)

        for idx, host in enumerate(self.active_hosts, 1):
            ip = host['ip']
            mac = host.get('mac', 'Unknown')
            hostname = host.get('hostname', 'Unknown')
            vendor = host.get('vendor', 'Unknown')
            os_info = host.get('os', '')
            model = host.get('model', '')
            open_ports = host.get('open_ports', [])

            # Formatear puertos
            ports_str = ", ".join([self.get_service_name_with_port(p) for p in open_ports]) if open_ports else "None"

            # Truncar campos largos
            hostname = hostname[:19] if len(hostname) > 19 else hostname
            vendor = vendor[:19] if len(vendor) > 19 else vendor
            os_info = os_info[:19] if len(os_info) > 19 else os_info
            model = model[:24] if len(model) > 24 else model
            ports_str = ports_str[:24] if len(ports_str) > 24 else ports_str

            print(f"{idx:<3} {hostname:<20} {ip:<16} {mac:<20} {vendor:<20} {os_info:<20} {model:<25} {ports_str:<25}")

        print("-" * 170)
        print(f"Total: {len(self.active_hosts)} hosts activos")

        # Info extra (vendor real, banners SSH/FTP)
        extras = [h for h in self.active_hosts if h.get('vendor_real') or h.get('deep_extra')]
        if extras:
            print("\n[INFO] DETALLES ADICIONALES:")
            print("-" * 80)
            for host in extras:
                print(f"  {host['ip']} ({host.get('hostname', 'Unknown')}):")
                if host.get('vendor_real'):
                    print(f"    Vendor real (cert/banner): {host['vendor_real']} (OUI dice: {host.get('vendor')})")
                for line in host.get('deep_extra', []):
                    print(f"    {line}")

        # Estadísticas por vendor
        print("\n[STAT] ESTADISTICAS POR FABRICANTE:")
        print("-" * 60)
        vendor_data = {}  # {vendor: [ips]}
        for host in self.active_hosts:
            v = host.get('vendor', 'Unknown')
            if v not in vendor_data:
                vendor_data[v] = []
            vendor_data[v].append(host['ip'])
        
        for v, ips in sorted(vendor_data.items(), key=lambda x: -len(x[1])):
            print(f"  {v:<35} {len(ips)} dispositivo(s)")
            # Listar IPs debajo (ordenadas numéricamente)
            for ip in sorted(ips, key=lambda x: tuple(int(p) for p in x.split('.'))):
                print(f"    - {ip}")

        # Estadísticas de puertos
        print("\n[STAT] PUERTOS MAS COMUNES:")
        print("-" * 60)
        port_data = {}  # {service: [ips]}
        for host in self.active_hosts:
            for port in host.get('open_ports', []):
                service = self.get_service_name_with_port(port)
                if service not in port_data:
                    port_data[service] = []
                port_data[service].append(host['ip'])
        
        for service, ips in sorted(port_data.items(), key=lambda x: -len(x[1])):
            print(f"  {service:<30} {len(ips)} dispositivo(s)")
            # Listar IPs debajo (ordenadas numéricamente)
            for ip in sorted(ips, key=lambda x: tuple(int(p) for p in x.split('.'))):
                print(f"    - {ip}")

    def deep_scan_phase(self, max_threads=10):
        """
        Fase 2: Deep scan de cada host activo en paralelo.
        Extrae info adicional de SSL certs, HTTP banners, UPnP, etc.
        Actualiza hostname/vendor/model si encuentra info mejor.
        """
        if not self.deep or not self.active_hosts:
            return

        print("\n")
        print("=" * 60)
        print("           >>> ESCANEO HEAVY EN PROGRESO <<<")
        print("=" * 60)
        print("[DEEP] Fase 2: Escaneo profundo de dispositivos")
        print("       (SSL certs, HTTP banners, SSH/FTP, UPnP)")
        print("=" * 60)

        total = len(self.active_hosts)
        completed = 0

        def deep_scan_host(host):
            try:
                return host, self.deep.deep_scan(
                    host['ip'],
                    host.get('open_ports', []),
                    timeout=2,
                    is_gateway=host.get('is_gateway', False)
                )
            except Exception:
                return host, None

        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = {executor.submit(deep_scan_host, h): h for h in self.active_hosts}

            for future in as_completed(futures):
                completed += 1
                host, deep_info = future.result()

                if deep_info:
                    # Mejorar hostname si era Unknown
                    if host.get('hostname') in (None, 'Unknown') and deep_info.get('hostname'):
                        host['hostname'] = deep_info['hostname']

                    # Mejorar vendor si encontramos uno mejor en el cert
                    if deep_info.get('vendor'):
                        cur_vendor = host.get('vendor', 'Unknown')
                        if cur_vendor in ('Unknown', 'Random MAC (Privacy)') or 'Random' in cur_vendor:
                            host['vendor'] = deep_info['vendor']
                        else:
                            host['vendor_real'] = deep_info['vendor']

                    if deep_info.get('model') and not host.get('model'):
                        host['model'] = deep_info['model']
                    if deep_info.get('os'):
                        host['os'] = deep_info['os']
                    if deep_info.get('extra'):
                        host['deep_extra'] = deep_info['extra']

                # Mostrar progreso con info encontrada
                hostname = host.get('hostname', 'Unknown')
                os_info = host.get('os', '')
                model = host.get('model', '')
                bits = []
                if os_info:
                    bits.append(f"OS={os_info}")
                if model:
                    bits.append(f"Model={model[:40]}")
                extra_str = f" [{', '.join(bits)}]" if bits else ""
                print(f"[{completed}/{total}] Deep: {host['ip']:<15} -> {hostname}{extra_str}")

        print("=" * 60)
        print(f"[DEEP] Escaneo profundo completado")
        print("=" * 60)

    def nmap_unknown_phase(self, max_threads=4, timeout=90):
        """
        Fase 3: Nmap agresivo SOLO a hosts que sigan en Unknown
        después de las fases 1 y 2.
        """
        if not self.nmap_ok:
            return

        # Filtrar hosts que aún están desconocidos
        unknowns = [
            h for h in self.active_hosts
            if (h.get('hostname') in (None, 'Unknown'))
            and not h.get('model')
            and not h.get('os')
        ]

        if not unknowns:
            print("\n[NMAP] No hay hosts Unknown que necesiten escaneo agresivo.")
            return

        print("\n")
        print("=" * 60)
        print("           >>> ESCANEO NMAP (HOSTS UNKNOWN) <<<")
        print("=" * 60)
        print(f"[NMAP] Fase 3: nmap -A -T4 sobre {len(unknowns)} hosts Unknown")
        print(f"       (esto puede tomar varios minutos)")
        print("=" * 60)

        total = len(unknowns)
        completed = 0

        def nmap_one(host):
            try:
                return host, self.nmap.get_aggressive_info(host['ip'], timeout=timeout)
            except Exception as e:
                return host, None

        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = {executor.submit(nmap_one, h): h for h in unknowns}

            for future in as_completed(futures):
                completed += 1
                host, nmap_info = future.result()

                if nmap_info:
                    if nmap_info.get('hostname') and host.get('hostname') in (None, 'Unknown'):
                        host['hostname'] = nmap_info['hostname']
                    if nmap_info.get('os') and not host.get('os'):
                        host['os'] = nmap_info['os']
                    if nmap_info.get('model') and not host.get('model'):
                        host['model'] = nmap_info['model']
                    if nmap_info.get('services'):
                        host['nmap_services'] = nmap_info['services']
                    if nmap_info.get('raw_lines'):
                        host.setdefault('deep_extra', []).extend(nmap_info['raw_lines'][:5])

                # Mostrar progreso
                hostname = host.get('hostname', 'Unknown')
                os_info = host.get('os', '')
                model = host.get('model', '')
                bits = []
                if os_info:
                    bits.append(f"OS={os_info[:30]}")
                if model:
                    bits.append(f"Model={model[:30]}")
                extra_str = f" [{', '.join(bits)}]" if bits else " [sin info]"
                print(f"[{completed}/{total}] Nmap: {host['ip']:<15} -> {hostname}{extra_str}")

        print("=" * 60)
        print(f"[NMAP] Escaneo agresivo completado")
        print("=" * 60)

    def classify_all(self):
        """Aplica el clasificador heuristico a cada host activo."""
        if not CLASSIFY_AVAILABLE:
            return
        for host in self.active_hosts:
            dtype, score, reasons = classify_device(host)
            host['device_type'] = dtype
            host['classify_score'] = score
            host['classify_reasons'] = reasons

    def persist_to_db(self):
        """Persiste el resultado del escaneo en SQLite."""
        if not self.db:
            return
        cidr = str(self.network)
        network_id = self.db.upsert_network(cidr, gateway=self.gateway_ip)
        scan_id = self.db.start_scan(network_id)

        # Asegurar clasificacion
        self.classify_all()

        for host in self.active_hosts:
            mac = host.get('mac', '')
            if not mac or mac == 'Unknown':
                continue

            device_id = self.db.upsert_device(
                network_id=network_id,
                mac=mac,
                last_ip=host.get('ip'),
                last_hostname=host.get('hostname'),
                vendor=host.get('vendor'),
                model=host.get('model'),
                os=host.get('os'),
                device_type=host.get('device_type'),
                is_gateway=host.get('is_gateway', False),
            )

            self.db.add_scan_result(
                scan_id=scan_id,
                device_id=device_id,
                ip=host.get('ip'),
                hostname=host.get('hostname'),
                open_ports=host.get('open_ports', []),
                extra={
                    'classify_score': host.get('classify_score'),
                    'classify_reasons': host.get('classify_reasons', [])[:10],
                    'deep_extra': host.get('deep_extra', []),
                    'os': host.get('os'),
                    'model': host.get('model'),
                }
            )

        self.db.finish_scan(scan_id, len(self.active_hosts))
        print(f"\n[DB] Persistido en {self.db.db_path} (scan_id={scan_id}, {len(self.active_hosts)} hosts)")

    def save_results_csv(self, filename="scan_results.csv"):
        """Guarda los resultados en un archivo CSV"""
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write("IP,MAC,Hostname,Vendor,DeviceType,OpenPorts\n")
                for host in self.active_hosts:
                    ports_str = ",".join([str(p) for p in host.get('open_ports', [])])
                    f.write(f"{host['ip']},{host.get('mac','Unknown')},{host.get('hostname','Unknown')},{host.get('vendor','Unknown')},{host.get('device_type','Unknown')},{ports_str}\n")
            print(f"\n[SAVE] Resultados guardados en: {filename}")
        except Exception as e:
            print(f"\n[X] Error guardando resultados: {e}")


def main():
    print("""
===========================================================
                    FING-PC Network Scanner
                   Escáner de Red Local
===========================================================
    """)
    
    scanner = NetworkScanner()
    scanner.scan_network()
    scanner.deep_scan_phase()
    scanner.nmap_unknown_phase()
    scanner.classify_all()
    scanner.persist_to_db()
    scanner.print_results()
    scanner.save_results_csv()
    
    print("\n[TIP] Tips para mejorar resultados:")
    print("   - Ejecuta como administrador/root")
    print("   - Instala mDNS:  pip install zeroconf")
    print("   - Instala nmap:  choco install nmap (Windows)")
    print("   - Las MACs aleatorias son por privacidad de moviles modernos")


if __name__ == "__main__":
    main()
