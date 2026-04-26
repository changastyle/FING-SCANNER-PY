#!/usr/bin/env python3
"""
DEEP UTILS - Escaneo profundo para extraer hostname/vendor/modelo de dispositivos

Combina varias técnicas:
- SSL certificate parsing
- HTTP banner / paths comunes
- SSDP/UPnP discovery dirigido
- Extracción de strings del cert binario
"""

import socket
import ssl
import re
import time
import platform
import subprocess
import urllib.request
import urllib.error


class DeepUtils:
    """Escaneo profundo de un dispositivo"""

    HTTP_PATHS = [
        '/',
        '/description.xml',
        '/RootDevice.xml',
        '/dms/CurDispInfo',
        '/ms/1.0/',
        '/api/v2/',
        '/HNAP1/',
        '/setup.cgi',
        '/info',
        '/doc/page/login.asp',
        '/doc/i18n/en-US.xml',
    ]

    XML_PATTERNS = {
        'modelName':    r'<modelName>([^<]+)</modelName>',
        'manufacturer': r'<manufacturer>([^<]+)</manufacturer>',
        'friendlyName': r'<friendlyName>([^<]+)</friendlyName>',
        'modelNumber':  r'<modelNumber>([^<]+)</modelNumber>',
        'deviceType':   r'<deviceType>([^<]+)</deviceType>',
        'title':        r'<title>([^<]+)</title>',
    }

    # Fingerprints: paths que retornan 401 o 200 e identifican el dispositivo
    DEVICE_FINGERPRINTS = [
        # (path, status_codes_validos, vendor, model_hint, os_hint)
        ('/ISAPI/System/deviceInfo', [200, 401], 'Hikvision/Annke', 'IP Camera/NVR', 'Linux (embedded)'),
        ('/SDK/deviceInfo', [200, 401], 'Hikvision/Annke', 'IP Camera/NVR', 'Linux (embedded)'),
        ('/cgi-bin/magicBox.cgi?action=getDeviceType', [200, 401], 'Dahua', 'IP Camera/NVR', 'Linux (embedded)'),
        ('/onvif/device_service', [200, 401, 405], 'ONVIF Device', 'IP Camera', None),
        ('/axis-cgi/param.cgi', [200, 401], 'Axis', 'IP Camera', 'Linux (embedded)'),
        ('/cgi-bin/luci', [200, 403], 'OpenWrt', 'Router', 'OpenWrt Linux'),
        ('/login.cgi', [200], None, 'Router/Embedded', None),
        ('/web/login.html', [200], None, 'Router/Embedded', None),
        ('/admin/', [200, 401], None, 'Admin Panel', None),
        ('/cgi-bin/webproc', [200, 401], 'TP-Link/D-Link', 'Router', None),
        ('/HNAP1/', [200, 405], 'D-Link', 'Router', None),
        ('/goform/', [200, 401], 'Tenda/Netgear', 'Router', None),
        ('/cgi-bin/system.cgi', [200, 401], None, 'Router', None),
        ('/dms/CurDispInfo', [200], 'Samsung', 'Smart TV', 'Tizen'),
        ('/sony/system', [200], 'Sony', 'Smart TV', 'Android TV'),
        ('/_synology', [200, 401, 403], 'Synology', 'NAS', 'DSM Linux'),
        ('/web/', [200, 401], None, 'Web Admin', None),
        ('/api/v2/', [200, 401], 'Samsung', 'Smart TV', 'Tizen'),
    ]

    def deep_scan(self, ip, open_ports, timeout=2, is_gateway=False):
        """
        Escaneo profundo. Retorna dict con info enriquecida:
        { 'hostname': str, 'vendor': str, 'model': str, 'os': str, 'extra': list }
        Si is_gateway=True, no se asignan modelos de cámara (preserva 'Router').
        """
        info = {
            'hostname': None,
            'vendor': None,
            'model': None,
            'os': None,
            'extra': [],
            'is_gateway': is_gateway,
        }

        # 1. SSL certificate (puerto 443/8443)
        if 443 in open_ports:
            self._scan_ssl(ip, 443, info, timeout)
        if 8443 in open_ports:
            self._scan_ssl(ip, 8443, info, timeout)

        # 2. HTTP banner / paths
        http_ports = [p for p in open_ports if p in [80, 8000, 8001, 8008, 8080, 9080]]
        for port in http_ports:
            self._scan_http(ip, port, info, timeout)

        # 3. SSH banner (puerto 22)
        if 22 in open_ports:
            self._scan_ssh(ip, 22, info, timeout)

        # 4. FTP banner (puerto 21)
        if 21 in open_ports:
            self._scan_ftp(ip, 21, info, timeout)

        # 5. RTSP (puerto 554/8554) - típico de cámaras IP
        for rtsp_port in [554, 8554]:
            if rtsp_port in open_ports:
                self._scan_rtsp(ip, rtsp_port, info, timeout)

        # 6. SSDP/UPnP discovery
        if 1900 in open_ports or any(p in open_ports for p in [80, 8001, 8008, 49152, 55000]):
            self._ssdp_query(ip, info, timeout)

        # 7. TTL fingerprinting (siempre, especialmente útil si no hay puertos abiertos)
        self._ttl_fingerprint(ip, info)

        return info

    def _ttl_fingerprint(self, ip, info):
        """
        Hace ping y analiza el TTL para inferir el OS.
        - TTL ~64  -> Linux/Mac/Android/iOS/BSD
        - TTL ~128 -> Windows
        - TTL ~255 -> Router/Switch/Cisco/IoT
        """
        try:
            system = platform.system().lower()
            if system == 'windows':
                cmd = ['ping', '-n', '1', '-w', '1500', ip]
            else:
                cmd = ['ping', '-c', '1', '-W', '2', ip]

            result = subprocess.run(cmd, capture_output=True, timeout=4)
            output = result.stdout.decode('utf-8', errors='ignore') if result.stdout else ''

            # Buscar TTL=N (Windows) o ttl=N (Linux)
            m = re.search(r'TTL[=:]\s*(\d+)', output, re.IGNORECASE)
            if not m:
                return
            ttl = int(m.group(1))

            # Inferir OS por TTL inicial (puede variar por hops, pero suele ser claro)
            os_guess = None
            if ttl <= 64:
                # Inicial 64 -> Linux/Mac/Android/iOS
                os_guess = 'Linux/Mac/Android/iOS'
            elif ttl <= 128:
                # Inicial 128 -> Windows
                os_guess = 'Windows'
            elif ttl <= 255:
                # Inicial 255 -> Router/Cisco/Solaris
                os_guess = 'Router/IoT/Cisco'

            info['extra'].append(f"Ping TTL={ttl} -> {os_guess}")

            # Solo asignar OS si no se detectó nada más específico
            if os_guess and not info.get('os'):
                info['os'] = os_guess

        except Exception:
            pass

    def _scan_ssh(self, ip, port, info, timeout):
        """Lee banner SSH para identificar OS/software"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))
            banner = sock.recv(256).decode('utf-8', errors='ignore').strip()
            sock.close()

            if banner.startswith('SSH-'):
                info['extra'].append(f"SSH: {banner}")

                # SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u1
                # SSH-2.0-OpenSSH_for_Windows_8.1
                # SSH-2.0-dropbear_2020.81
                # SSH-2.0-Cisco-1.25
                m = re.match(r'SSH-[\d.]+-(.+)', banner)
                if m:
                    sw = m.group(1).strip()

                    # Identificar OS por software
                    sw_low = sw.lower()
                    if 'windows' in sw_low:
                        info['os'] = info['os'] or 'Windows'
                    elif 'debian' in sw_low:
                        info['os'] = info['os'] or 'Debian Linux'
                    elif 'ubuntu' in sw_low:
                        info['os'] = info['os'] or 'Ubuntu Linux'
                    elif 'raspbian' in sw_low:
                        info['os'] = info['os'] or 'Raspberry Pi OS'
                    elif 'freebsd' in sw_low:
                        info['os'] = info['os'] or 'FreeBSD'
                    elif 'dropbear' in sw_low:
                        info['os'] = info['os'] or 'Linux (embedded/router)'
                    elif 'openssh' in sw_low:
                        info['os'] = info['os'] or 'Linux/Unix'
                    elif 'cisco' in sw_low:
                        info['os'] = info['os'] or 'Cisco IOS'
                        info['vendor'] = info['vendor'] or 'Cisco'
                    elif 'mikrotik' in sw_low or 'rosssh' in sw_low:
                        info['os'] = info['os'] or 'MikroTik RouterOS'
                        info['vendor'] = info['vendor'] or 'MikroTik'

                    # Software como modelo si no tenemos otro
                    if not info['model']:
                        info['model'] = sw[:60]
        except Exception:
            pass

    def _scan_rtsp(self, ip, port, info, timeout):
        """Envía OPTIONS RTSP para obtener banner del servidor"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))
            request = (
                f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\n"
                "CSeq: 1\r\n"
                "User-Agent: FING-PC\r\n\r\n"
            )
            sock.send(request.encode())
            response = sock.recv(2048).decode('utf-8', errors='ignore')
            sock.close()

            if 'RTSP/' in response:
                # Extraer Server header
                server_match = re.search(r'Server:\s*([^\r\n]+)', response, re.IGNORECASE)
                server = server_match.group(1).strip() if server_match else 'Unknown'
                info['extra'].append(f"RTSP {port}: {server}")

                # Es una cámara IP / streaming server
                if not info['model']:
                    info['model'] = 'IP Camera/Streaming Device'

                # Identificar vendor por el banner RTSP
                server_low = server.lower()
                if 'hikvision' in server_low:
                    info['vendor'] = info['vendor'] or 'Hikvision/Annke'
                elif 'dahua' in server_low:
                    info['vendor'] = info['vendor'] or 'Dahua'
                elif 'axis' in server_low:
                    info['vendor'] = info['vendor'] or 'Axis'
                elif 'gstreamer' in server_low:
                    info['vendor'] = info['vendor'] or 'GStreamer'
                elif 'live555' in server_low:
                    info['vendor'] = info['vendor'] or 'Live555 (camera)'
                elif server != 'Unknown' and not info['vendor']:
                    info['vendor'] = server[:40]

                if not info['os']:
                    info['os'] = 'Linux (embedded)'
        except Exception:
            pass

    def _scan_ftp(self, ip, port, info, timeout):
        """Lee banner FTP"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))
            banner = sock.recv(256).decode('utf-8', errors='ignore').strip()
            sock.close()

            if banner.startswith('220'):
                info['extra'].append(f"FTP: {banner[:80]}")
                if 'filezilla' in banner.lower():
                    info['os'] = info['os'] or 'Windows'
                elif 'vsftpd' in banner.lower() or 'proftpd' in banner.lower():
                    info['os'] = info['os'] or 'Linux'
        except Exception:
            pass

    def _scan_ssl(self, ip, port, info, timeout):
        """Extrae info del certificado SSL"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            try:
                context.options |= ssl.OP_LEGACY_SERVER_CONNECT
            except Exception:
                pass

            with socket.create_connection((ip, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=ip) as ssock:
                    cert = ssock.getpeercert()
                    cert_bin = ssock.getpeercert(binary_form=True)

                    # Subject -> commonName
                    if cert:
                        for item in cert.get('subject', []):
                            if item[0][0] == 'commonName':
                                cn = item[0][1]
                                if cn and not cn.replace('.', '').replace(':', '').isdigit():
                                    info['hostname'] = info['hostname'] or cn
                                break

                        for item in cert.get('issuer', []):
                            if item[0][0] == 'organizationName':
                                org = item[0][1]
                                if org:
                                    info['vendor'] = info['vendor'] or org
                                    break

                    # Strings del cert binario (cuando subject no se parsea)
                    if cert_bin:
                        ascii_strings = re.findall(rb'[A-Za-z][A-Za-z0-9._-]{4,}', cert_bin)
                        unique = list(dict.fromkeys(s.decode('ascii') for s in ascii_strings))

                        # Buscar nombres de empresas conocidas
                        vendors = ['Huawei', 'Samsung', 'Apple', 'Sony', 'LG', 'Xiaomi',
                                   'TP-Link', 'Asus', 'Cisco', 'Hikvision', 'Dahua',
                                   'Microsoft', 'Google', 'Amazon', 'Lenovo']
                        for s in unique:
                            for v in vendors:
                                if v.lower() in s.lower():
                                    info['vendor'] = info['vendor'] or v
                                    break

                        # Buscar hostnames .home, .local
                        for s in unique:
                            if s.endswith('.home') or s.endswith('.local'):
                                if not info['hostname']:
                                    info['hostname'] = s
                                info['extra'].append(s)
                                break

        except Exception:
            pass

    def _scan_http(self, ip, port, info, timeout):
        """Escanea paths HTTP comunes y fingerprinting"""
        # 1. Probar paths normales (extraer info)
        for path in self.HTTP_PATHS:
            try:
                url = f"http://{ip}:{port}{path}"
                req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
                with urllib.request.urlopen(req, timeout=timeout) as response:
                    content = response.read(8192).decode('utf-8', errors='ignore')
                    headers = dict(response.headers)
                    self._parse_http_response(content, headers, info)
            except Exception:
                pass

        # 2. Fingerprinting: probar endpoints distintivos (acepta también 401/403)
        for path, valid_codes, vendor_hint, model_hint, os_hint in self.DEVICE_FINGERPRINTS:
            try:
                url = f"http://{ip}:{port}{path}"
                req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
                # No seguir redirects para detectar 401/403 limpio
                code = None
                content = ''
                headers = {}
                try:
                    with urllib.request.urlopen(req, timeout=timeout) as response:
                        code = response.status
                        content = response.read(4096).decode('utf-8', errors='ignore')
                        headers = dict(response.headers)
                except urllib.error.HTTPError as e:
                    code = e.code
                    try:
                        content = e.read(2048).decode('utf-8', errors='ignore')
                        headers = dict(e.headers) if e.headers else {}
                    except Exception:
                        pass

                if code in valid_codes:
                    info['extra'].append(f"HTTP {port} {path} -> {code} (fingerprint match)")
                    if vendor_hint and not info['vendor']:
                        info['vendor'] = vendor_hint
                    # Si es gateway, NO sobreescribir model con cámara/NVR
                    is_camera_model = model_hint and ('Camera' in model_hint or 'NVR' in model_hint)
                    if model_hint and not info['model'] and not (info.get('is_gateway') and is_camera_model):
                        info['model'] = model_hint
                    if os_hint and not info['os']:
                        info['os'] = os_hint
                    # Parsear contenido también (puede tener WWW-Authenticate realm)
                    self._parse_http_response(content, headers, info)
            except Exception:
                pass

    def _parse_http_response(self, content, headers, info):
        """Extrae info de body+headers HTTP"""
        # Server header
        server = headers.get('Server', '')
        if server and not info['vendor']:
            if not any(s in server.lower() for s in ['apache', 'nginx', 'iis', 'webserver']):
                info['vendor'] = server[:40]

        # WWW-Authenticate realm (suele tener nombre del producto)
        auth = headers.get('WWW-Authenticate', '')
        m = re.search(r'realm="([^"]+)"', auth)
        if m and not info['model']:
            info['model'] = m.group(1)[:60]

        # XML/UPnP patterns
        for key, pattern in self.XML_PATTERNS.items():
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                value = match.group(1).strip()
                if not value or len(value) > 80:
                    continue
                if key == 'friendlyName' and not info['hostname']:
                    info['hostname'] = value
                elif key == 'manufacturer' and not info['vendor']:
                    info['vendor'] = value
                elif key in ('modelName', 'modelNumber') and not info['model']:
                    info['model'] = value
                elif key == 'title' and not info['hostname'] and len(value) < 40:
                    # Filtrar títulos genéricos / errores / loading screens
                    bad_titles = ['document error', 'unauthorized', 'forbidden', 'not found',
                                  'login', 'index of', 'error', 'welcome', 'home', 'untitled',
                                  'waiting', 'loading', 'please wait', 'redirecting',
                                  'sign in', 'log in', 'authentication', 'access denied',
                                  '404', '403', '401', '500', 'bad request']
                    if not any(bad in value.lower() for bad in bad_titles):
                        info['hostname'] = value

        # Detectar marcas conocidas en el HTML (texto, comentarios, JS, CSS paths)
        brand_patterns = [
            (r'\bAnnke\b', 'Annke', 'IP Camera'),
            (r'\bHikvision\b', 'Hikvision', 'IP Camera/NVR'),
            (r'\bDahua\b', 'Dahua', 'IP Camera/NVR'),
            (r'\bAxis Communications\b', 'Axis', 'IP Camera'),
            (r'\bUbiquiti\b', 'Ubiquiti', 'Network Device'),
            (r'\bMikroTik\b|RouterOS', 'MikroTik', 'Router'),
            (r'\bTP-?Link\b', 'TP-Link', 'Router'),
            (r'\bD-?Link\b', 'D-Link', 'Router'),
            (r'\bNetgear\b', 'Netgear', 'Router'),
            (r'\bAsus\b', 'Asus', 'Router'),
            (r'\bSynology\b', 'Synology', 'NAS'),
            (r'\bQNAP\b', 'QNAP', 'NAS'),
            (r'\bOpenWrt\b', 'OpenWrt', 'Router'),
            (r'\bpfSense\b', 'pfSense', 'Firewall'),
            (r'\bHuawei\b', 'Huawei', 'Network Device'),
            (r'\bXiaomi\b|MiWiFi', 'Xiaomi', 'IoT/Router'),
            (r'\bRaspberry\s*Pi\b', 'Raspberry Pi', 'SBC'),
            (r'\bphpMyAdmin\b', None, 'phpMyAdmin'),
            (r'\bPlex\b', 'Plex', 'Media Server'),
            (r'\bJellyfin\b', 'Jellyfin', 'Media Server'),
            (r'\bHome Assistant\b', 'Home Assistant', 'Smart Home'),
            (r'\bUniFi\b', 'Ubiquiti', 'UniFi Device'),
            (r'\bFortinet\b|FortiGate', 'Fortinet', 'Firewall'),
        ]
        for pattern, vendor, model in brand_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                if vendor and not info['vendor']:
                    info['vendor'] = vendor
                # Si es gateway, no marcar como cámara/NVR
                is_camera = model and ('Camera' in model or 'NVR' in model)
                if model and not info['model'] and not (info.get('is_gateway') and is_camera):
                    info['model'] = model

        # Buscar copyright / meta author
        m = re.search(r'(?:©|Copyright|\(c\))\s*(?:\d{4}\s*)?([A-Z][A-Za-z0-9 ._-]{2,40})', content)
        if m and not info['vendor']:
            cand = m.group(1).strip()
            if cand and len(cand) < 50:
                info['vendor'] = cand

        # Meta name="application-name"
        m = re.search(r'<meta\s+name=["\']application-name["\']\s+content=["\']([^"\']+)["\']', content, re.IGNORECASE)
        if m and not info['model']:
            info['model'] = m.group(1)[:60]

    def _ssdp_query(self, ip, info, timeout):
        """SSDP M-SEARCH dirigido al host"""
        msg = (
            'M-SEARCH * HTTP/1.1\r\n'
            'HOST: 239.255.255.250:1900\r\n'
            'MAN: "ssdp:discover"\r\n'
            'MX: 2\r\n'
            'ST: ssdp:all\r\n\r\n'
        )

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            sock.sendto(msg.encode(), (ip, 1900))

            location = None
            start = time.time()
            while time.time() - start < timeout:
                try:
                    data, addr = sock.recvfrom(4096)
                    if addr[0] == ip:
                        response = data.decode('utf-8', errors='ignore')
                        m = re.search(r'LOCATION:\s*(\S+)', response, re.IGNORECASE)
                        if m:
                            location = m.group(1)
                            break
                except socket.timeout:
                    break
            sock.close()

            # Descargar descripción XML si hay LOCATION
            if location:
                try:
                    with urllib.request.urlopen(location, timeout=timeout) as r:
                        xml = r.read(8192).decode('utf-8', errors='ignore')
                        for key, pattern in self.XML_PATTERNS.items():
                            match = re.search(pattern, xml, re.IGNORECASE)
                            if match:
                                value = match.group(1).strip()
                                if not value or len(value) > 80:
                                    continue
                                if key == 'friendlyName' and not info['hostname']:
                                    info['hostname'] = value
                                elif key == 'manufacturer' and not info['vendor']:
                                    info['vendor'] = value
                                elif key in ('modelName', 'modelNumber') and not info['model']:
                                    info['model'] = value
                except Exception:
                    pass

        except Exception:
            pass
