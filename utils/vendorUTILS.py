#!/usr/bin/env python3
"""
VENDOR UTILS - Identificación de fabricantes por dirección MAC

¿QUÉ ES OUI?
------------
OUI (Organizationally Unique Identifier) son los primeros 3 bytes de una MAC.
Identifican al fabricante del dispositivo.

Ejemplo:
- MAC: 38:fc:98:73:30:d9
- OUI: 38:fc:98 -> Huawei

DETECCIÓN DE MAC ALEATORIA:
---------------------------
Smartphones modernos (iOS 14+, Android 10+) usan MACs aleatorias por privacidad.
Estas MACs tienen el bit "locally administered" activado.
- El segundo dígito es: 2, 6, A, o E
- Ejemplo: 4A:DF:48:80:2D:7A es una MAC aleatoria

INSTALACIÓN OPCIONAL (más vendors):
-----------------------------------
pip install mac-vendor-lookup
"""

import re


# Base de datos mini de OUIs comunes (los más típicos en redes domésticas)
OUI_DATABASE = {
    # Apple
    "00:03:93": "Apple", "00:0a:27": "Apple", "00:0a:95": "Apple",
    "00:25:00": "Apple", "00:26:08": "Apple", "00:26:bb": "Apple",
    "04:0c:ce": "Apple", "04:f7:e4": "Apple", "08:70:45": "Apple",
    "0c:74:c2": "Apple", "10:9a:dd": "Apple", "14:99:e2": "Apple",
    "18:af:8f": "Apple", "1c:ab:a7": "Apple", "20:c9:d0": "Apple",
    "28:cf:da": "Apple", "2c:b4:3a": "Apple", "30:f7:c5": "Apple",
    "34:c0:59": "Apple", "38:c9:86": "Apple", "3c:07:54": "Apple",
    "40:30:04": "Apple", "44:00:10": "Apple", "48:74:6e": "Apple",
    "4c:b1:99": "Apple", "50:7a:55": "Apple", "54:26:96": "Apple",
    "58:55:ca": "Apple", "5c:96:9d": "Apple", "60:33:4b": "Apple",
    "64:a3:cb": "Apple", "68:5b:35": "Apple", "6c:40:08": "Apple",
    "70:cd:60": "Apple", "74:e1:b6": "Apple", "78:7e:61": "Apple",
    "7c:11:be": "Apple", "80:ea:96": "Apple", "84:38:35": "Apple",
    "88:1f:a1": "Apple", "8c:58:77": "Apple", "90:b2:1f": "Apple",
    "94:e9:6a": "Apple", "98:01:a7": "Apple", "9c:84:bf": "Apple",
    "a4:b1:97": "Apple", "a8:5b:78": "Apple", "ac:bc:32": "Apple",
    "b0:34:95": "Apple", "b4:f0:ab": "Apple", "b8:09:8a": "Apple",
    "bc:52:b7": "Apple", "c0:9f:42": "Apple", "c4:b3:01": "Apple",
    "c8:2a:14": "Apple", "cc:08:8d": "Apple", "d0:81:7a": "Apple",
    "d4:90:9c": "Apple", "d8:1d:72": "Apple", "dc:2b:2a": "Apple",
    "e0:b9:ba": "Apple", "e4:8b:7f": "Apple", "e8:8d:28": "Apple",
    "f0:18:98": "Apple", "f4:0f:24": "Apple", "f8:1e:df": "Apple",
    "fc:25:3f": "Apple",

    # Samsung
    "00:12:fb": "Samsung", "00:15:b9": "Samsung", "00:16:32": "Samsung",
    "00:17:c9": "Samsung", "00:1a:8a": "Samsung", "00:1d:25": "Samsung",
    "00:1e:7d": "Samsung", "00:21:19": "Samsung", "00:23:99": "Samsung",
    "00:24:54": "Samsung", "00:26:37": "Samsung", "08:08:c2": "Samsung",
    "08:fc:88": "Samsung", "0c:14:20": "Samsung", "0c:71:5d": "Samsung",
    "14:1a:a3": "Samsung", "14:7d:c5": "Samsung", "18:1e:b0": "Samsung",
    "18:3a:2d": "Samsung", "1c:5a:3e": "Samsung", "1c:62:b8": "Samsung",
    "20:13:e0": "Samsung", "20:64:32": "Samsung", "24:4b:f1": "Samsung",
    "28:39:5e": "Samsung", "28:98:7b": "Samsung", "2c:0e:3d": "Samsung",
    "30:19:66": "Samsung", "30:cd:a7": "Samsung", "34:23:ba": "Samsung",
    "38:0a:94": "Samsung", "38:aa:3c": "Samsung", "3c:5a:37": "Samsung",
    "3c:8b:fe": "Samsung", "3c:bd:d8": "Samsung", "40:0e:85": "Samsung",
    "44:00:4e": "Samsung", "48:5a:3f": "Samsung", "4c:3c:16": "Samsung",
    "50:01:bb": "Samsung", "50:cc:f8": "Samsung", "54:46:6b": "Samsung",
    "5c:0a:5b": "Samsung", "5c:49:7d": "Samsung", "5c:f6:dc": "Samsung",
    "60:6b:bd": "Samsung", "64:1c:b0": "Samsung", "68:eb:ae": "Samsung",
    "6c:b7:f4": "Samsung", "70:28:8b": "Samsung", "74:45:8a": "Samsung",
    "78:1f:db": "Samsung", "78:25:ad": "Samsung", "7c:0b:c6": "Samsung",
    "80:18:a7": "Samsung", "84:25:db": "Samsung", "88:32:9b": "Samsung",
    "8c:71:f8": "Samsung", "94:35:0a": "Samsung", "98:0c:82": "Samsung",
    "9c:02:98": "Samsung", "a0:0b:ba": "Samsung", "a0:75:91": "Samsung",
    "a4:eb:d3": "Samsung", "ac:36:13": "Samsung", "b0:47:bf": "Samsung",
    "b4:62:93": "Samsung", "bc:14:85": "Samsung", "c0:bd:d1": "Samsung",
    "c4:42:02": "Samsung", "c8:14:79": "Samsung", "cc:07:ab": "Samsung",
    "d0:17:6a": "Samsung", "d0:fc:cc": "Samsung", "d4:87:d8": "Samsung",
    "d8:31:cf": "Samsung", "dc:71:44": "Samsung", "e0:91:f5": "Samsung",
    "e4:12:1d": "Samsung", "e8:1e:92": "Samsung", "ec:1f:72": "Samsung",
    "f0:25:b7": "Samsung", "f4:09:d8": "Samsung", "f8:04:2e": "Samsung",
    "fc:00:12": "Samsung",

    # Huawei
    "00:18:82": "Huawei", "00:25:9e": "Huawei", "00:e0:fc": "Huawei",
    "04:02:1f": "Huawei", "04:bd:70": "Huawei", "04:f9:38": "Huawei",
    "08:19:a6": "Huawei", "08:7a:4c": "Huawei", "0c:37:dc": "Huawei",
    "10:1b:54": "Huawei", "10:c6:1f": "Huawei", "18:c5:8a": "Huawei",
    "1c:8e:5c": "Huawei", "20:0b:c7": "Huawei", "24:09:95": "Huawei",
    "28:31:52": "Huawei", "2c:9d:1e": "Huawei", "30:87:30": "Huawei",
    "34:6a:c2": "Huawei", "38:bc:01": "Huawei", "38:fc:98": "Huawei",
    "3c:df:bd": "Huawei", "44:55:c4": "Huawei", "48:00:31": "Huawei",
    "4c:1f:cc": "Huawei", "50:01:d9": "Huawei", "54:25:ea": "Huawei",
    "58:60:5f": "Huawei", "5c:4c:a9": "Huawei", "60:de:44": "Huawei",
    "64:a6:51": "Huawei", "68:a0:3e": "Huawei", "70:7b:e8": "Huawei",
    "78:1d:ba": "Huawei", "7c:11:cb": "Huawei", "80:13:17": "Huawei",
    "84:a8:e4": "Huawei", "88:40:3b": "Huawei", "8c:34:fd": "Huawei",
    "90:67:1c": "Huawei", "94:04:9c": "Huawei", "98:e7:f5": "Huawei",
    "9c:28:ef": "Huawei", "a0:08:6f": "Huawei", "a4:99:47": "Huawei",
    "a8:c8:3a": "Huawei", "ac:4e:91": "Huawei", "b4:15:13": "Huawei",
    "b8:08:cf": "Huawei", "bc:25:e0": "Huawei", "c0:70:09": "Huawei",
    "c4:05:28": "Huawei", "c8:51:95": "Huawei", "cc:96:a0": "Huawei",
    "d0:17:c2": "Huawei", "d4:6e:5c": "Huawei", "d8:49:0b": "Huawei",
    "dc:09:4c": "Huawei", "e0:97:96": "Huawei", "e4:c2:d1": "Huawei",
    "e8:bd:d1": "Huawei", "ec:23:3d": "Huawei", "f4:8e:38": "Huawei",
    "f8:01:13": "Huawei", "fc:48:ef": "Huawei",

    # Xiaomi
    "00:9e:c8": "Xiaomi", "0c:1d:af": "Xiaomi", "10:2a:b3": "Xiaomi",
    "14:f6:5a": "Xiaomi", "18:59:36": "Xiaomi", "20:82:c0": "Xiaomi",
    "28:6c:07": "Xiaomi", "28:e3:1f": "Xiaomi", "34:80:b3": "Xiaomi",
    "34:ce:00": "Xiaomi", "38:a4:ed": "Xiaomi", "3c:bd:3e": "Xiaomi",
    "40:31:3c": "Xiaomi", "50:64:2b": "Xiaomi", "50:8f:4c": "Xiaomi",
    "58:44:98": "Xiaomi", "5c:c7:5e": "Xiaomi", "64:09:80": "Xiaomi",
    "64:b4:73": "Xiaomi", "64:cc:2e": "Xiaomi", "68:df:dd": "Xiaomi",
    "74:23:44": "Xiaomi", "78:11:dc": "Xiaomi", "7c:1d:d9": "Xiaomi",
    "84:1b:38": "Xiaomi", "8c:53:c3": "Xiaomi", "8c:be:be": "Xiaomi",
    "94:65:2d": "Xiaomi", "98:fa:e3": "Xiaomi", "9c:99:a0": "Xiaomi",
    "a0:86:c6": "Xiaomi", "ac:c1:ee": "Xiaomi", "ac:f7:f3": "Xiaomi",
    "b0:e2:35": "Xiaomi", "c4:0b:cb": "Xiaomi", "d4:97:0b": "Xiaomi",
    "f0:b4:29": "Xiaomi", "f4:8b:32": "Xiaomi", "f8:a4:5f": "Xiaomi",
    "fc:64:ba": "Xiaomi",

    # TP-Link
    "14:cc:20": "TP-Link", "14:cf:92": "TP-Link", "14:cf:e2": "TP-Link",
    "14:e6:e4": "TP-Link", "18:a6:f7": "TP-Link", "18:d6:c7": "TP-Link",
    "1c:3b:f3": "TP-Link", "1c:61:b4": "TP-Link", "1c:fa:68": "TP-Link",
    "28:2c:b2": "TP-Link", "28:87:ba": "TP-Link", "30:b5:c2": "TP-Link",
    "30:fc:68": "TP-Link", "34:60:f9": "TP-Link", "34:e8:94": "TP-Link",
    "38:83:45": "TP-Link", "3c:46:d8": "TP-Link", "3c:84:6a": "TP-Link",
    "40:16:9f": "TP-Link", "40:a5:ef": "TP-Link", "44:e9:dd": "TP-Link",
    "48:8f:5a": "TP-Link", "4c:e1:73": "TP-Link", "4c:e6:76": "TP-Link",
    "50:bd:5f": "TP-Link", "50:c7:bf": "TP-Link", "50:d4:f7": "TP-Link",
    "54:af:97": "TP-Link", "54:c8:0f": "TP-Link", "60:32:b1": "TP-Link",
    "60:3a:7c": "TP-Link", "64:6e:97": "TP-Link", "64:70:02": "TP-Link",
    "68:ff:7b": "TP-Link", "6c:5a:b0": "TP-Link", "70:4f:57": "TP-Link",
    "74:da:38": "TP-Link", "78:8a:20": "TP-Link", "78:a3:51": "TP-Link",
    "78:db:2f": "TP-Link", "80:8f:e8": "TP-Link", "84:16:f9": "TP-Link",
    "84:d8:1b": "TP-Link", "8c:a6:df": "TP-Link", "90:9a:4a": "TP-Link",
    "90:f6:52": "TP-Link", "98:da:c4": "TP-Link", "98:de:d0": "TP-Link",
    "9c:5c:8e": "TP-Link", "a0:1b:29": "TP-Link", "a0:f3:c1": "TP-Link",
    "a4:2b:b0": "TP-Link", "ac:84:c6": "TP-Link", "b0:48:7a": "TP-Link",
    "b0:4e:26": "TP-Link", "bc:46:99": "TP-Link", "c0:25:e9": "TP-Link",
    "c0:4a:00": "TP-Link", "c0:c9:e3": "TP-Link", "c4:6e:1f": "TP-Link",
    "c4:e9:84": "TP-Link", "cc:32:e5": "TP-Link", "d0:76:e7": "TP-Link",
    "d8:0d:17": "TP-Link", "dc:9f:db": "TP-Link", "e4:c3:2a": "TP-Link",
    "e8:48:b8": "TP-Link", "ec:08:6b": "TP-Link", "f0:f2:49": "TP-Link",
    "f4:28:53": "TP-Link", "f4:ec:38": "TP-Link", "f4:f2:6d": "TP-Link",

    # Intel
    "00:0e:0c": "Intel", "00:11:75": "Intel", "00:13:02": "Intel",
    "00:13:20": "Intel", "00:13:ce": "Intel", "00:13:e8": "Intel",
    "00:15:00": "Intel", "00:15:17": "Intel", "00:16:6f": "Intel",
    "00:16:76": "Intel", "00:18:de": "Intel", "00:19:d1": "Intel",
    "00:1b:21": "Intel", "00:1c:bf": "Intel", "00:1d:e0": "Intel",
    "00:1e:64": "Intel", "00:1f:3a": "Intel", "00:21:5c": "Intel",
    "00:22:fa": "Intel", "00:23:14": "Intel", "00:24:d6": "Intel",
    "00:26:c6": "Intel", "00:27:0e": "Intel", "00:90:27": "Intel",
    "00:a0:c9": "Intel", "08:11:96": "Intel", "0c:8b:fd": "Intel",
    "10:0b:a9": "Intel", "10:4a:7d": "Intel", "10:f1:f2": "Intel",
    "1c:3e:84": "Intel", "1c:69:7a": "Intel", "1c:bf:ce": "Intel",
    "24:77:03": "Intel", "28:b2:bd": "Intel", "28:d2:44": "Intel",
    "2c:33:7a": "Intel", "2c:6e:85": "Intel", "30:24:32": "Intel",
    "34:13:e8": "Intel", "34:64:a9": "Intel", "34:e6:d7": "Intel",
    "3c:97:0e": "Intel", "3c:a9:f4": "Intel", "3c:fd:fe": "Intel",
    "40:25:c2": "Intel", "40:a8:f0": "Intel", "44:85:00": "Intel",
    "48:51:b7": "Intel", "4c:34:88": "Intel", "4c:79:6e": "Intel",
    "4c:80:93": "Intel", "4c:eb:42": "Intel", "50:2d:f4": "Intel",
    "54:35:30": "Intel", "54:9f:35": "Intel", "54:e1:ad": "Intel",
    "58:91:cf": "Intel", "58:a8:39": "Intel", "5c:51:4f": "Intel",
    "5c:e0:c5": "Intel", "5c:f9:dd": "Intel", "60:36:dd": "Intel",
    "60:67:20": "Intel", "60:f2:62": "Intel", "64:80:99": "Intel",
    "64:bc:0c": "Intel", "68:5d:43": "Intel", "68:7f:74": "Intel",
    "6c:29:95": "Intel", "6c:88:14": "Intel", "70:1c:e7": "Intel",
    "70:1f:14": "Intel", "74:e5:0b": "Intel", "78:0c:b8": "Intel",
    "78:92:9c": "Intel", "7c:5c:f8": "Intel", "7c:7a:91": "Intel",
    "80:19:34": "Intel", "84:3a:4b": "Intel", "84:fd:d1": "Intel",
    "8c:f8:c5": "Intel", "94:65:9c": "Intel", "94:c6:91": "Intel",
    "94:e2:3c": "Intel", "98:4f:ee": "Intel", "9c:b6:d0": "Intel",
    "9c:fc:e8": "Intel", "a0:36:9f": "Intel", "a0:88:b4": "Intel",
    "a4:34:d9": "Intel", "a4:c4:94": "Intel", "ac:72:89": "Intel",
    "ac:7b:a1": "Intel", "ac:fd:ce": "Intel", "b4:6d:83": "Intel",
    "b4:b6:76": "Intel", "b8:9a:2a": "Intel", "bc:0f:64": "Intel",
    "bc:54:51": "Intel", "bc:77:37": "Intel", "c0:b6:f9": "Intel",
    "c4:54:44": "Intel", "c4:8e:8f": "Intel", "c8:34:8e": "Intel",
    "c8:f7:33": "Intel", "d0:7e:35": "Intel", "d4:25:8b": "Intel",
    "d4:3b:04": "Intel", "d8:f2:ca": "Intel", "dc:53:60": "Intel",
    "dc:fb:48": "Intel", "e0:94:67": "Intel", "e4:42:a6": "Intel",
    "e8:b1:fc": "Intel", "ec:08:6b": "Intel", "f0:1f:af": "Intel",
    "f8:16:54": "Intel", "fc:f8:ae": "Intel",

    # Otros comunes
    "00:23:c1": "Lenovo", "2c:19:5c": "Liteon (Asus/Acer)",
    "5c:d8:9e": "Hon Hai/Foxconn", "d0:3b:f4": "ASRock",
    "48:12:8f": "Hangzhou Hikvision", "00:11:32": "Synology",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi", "00:1a:11": "Google",
    "f4:f5:d8": "Google", "f4:f5:e8": "Google",
    "00:50:56": "VMware", "08:00:27": "VirtualBox",
    "00:1c:42": "Parallels", "00:0c:29": "VMware",
    "ac:de:48": "Apple (Private)", "00:50:c2": "IEEE Registration",
    "00:0d:b9": "PC Engines", "1a:fe:34": "Random/Privacy",
}


class VendorUtils:
    """Clase para identificar fabricantes por dirección MAC"""

    def __init__(self):
        self.online_lookup_available = self.check_online_lookup()

    def check_online_lookup(self):
        """Verifica si está disponible la librería mac-vendor-lookup"""
        try:
            from mac_vendor_lookup import MacLookup
            return True
        except ImportError:
            return False

    def get_vendor(self, mac):
        """
        Obtiene el fabricante a partir de una MAC address

        Args:
            mac (str): Dirección MAC (formatos: aa:bb:cc:dd:ee:ff o aa-bb-cc-dd-ee-ff)

        Returns:
            str: Nombre del fabricante o "Unknown"
        """
        if not mac or mac == "Unknown":
            return "Unknown"

        # Normalizar MAC: quitar separadores y poner en lowercase
        mac_clean = mac.lower().replace("-", ":").replace(".", ":")

        # Verificar si es MAC aleatoria/privacy
        if self.is_random_mac(mac_clean):
            return "Random MAC (Privacy)"

        # Obtener OUI (primeros 6 caracteres hex)
        oui = mac_clean[:8]  # aa:bb:cc

        # Buscar en base de datos local
        if oui in OUI_DATABASE:
            return OUI_DATABASE[oui]

        # Intentar lookup online (macvendors.co API)
        vendor = self._online_lookup_api(mac)
        if vendor != "Unknown":
            return vendor

        # Intentar lookup online si está disponible mac-vendor-lookup
        if self.online_lookup_available:
            return self._online_lookup(mac)

        return "Unknown"

    def _online_lookup_api(self, mac):
        """Lookup online usando macvendors.co API"""
        try:
            import urllib.request
            import json
            
            mac_clean = mac.replace("-", ":").replace(".", ":")
            url = f"https://api.macvendors.com/{mac_clean}"
            
            request = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(request, timeout=2) as response:
                vendor = response.read().decode('utf-8')
                if vendor and vendor != "Unknown":
                    return vendor[:50]  # Limitar longitud
        except Exception:
            pass
        return "Unknown"

    def is_random_mac(self, mac):
        """
        Detecta si una MAC es aleatoria (privacy MAC)

        Una MAC es locally administered (aleatoria) si el segundo bit menos
        significativo del primer byte está activado (bit U/L).
        El segundo dígito hex será: 2, 6, A, o E

        Args:
            mac (str): MAC address normalizada (con :)

        Returns:
            bool: True si es MAC aleatoria
        """
        try:
            mac_clean = mac.replace(":", "").replace("-", "").lower()
            if len(mac_clean) < 2:
                return False

            second_char = mac_clean[1]
            return second_char in ['2', '6', 'a', 'e']
        except Exception:
            return False

    def _online_lookup(self, mac):
        """Lookup online usando mac-vendor-lookup"""
        try:
            from mac_vendor_lookup import MacLookup
            mac_lookup = MacLookup()
            return mac_lookup.lookup(mac)
        except Exception:
            return "Unknown"

    def get_device_type(self, mac, vendor=None):
        """
        Intenta deducir el tipo de dispositivo basado en MAC/vendor

        Args:
            mac (str): Dirección MAC
            vendor (str): Nombre del fabricante (opcional)

        Returns:
            str: Tipo de dispositivo estimado
        """
        if not vendor:
            vendor = self.get_vendor(mac)

        vendor_lower = vendor.lower()

        if "apple" in vendor_lower:
            return "iPhone/iPad/Mac"
        elif "samsung" in vendor_lower:
            return "Samsung (Phone/TV)"
        elif "huawei" in vendor_lower:
            return "Huawei (Phone/Router)"
        elif "xiaomi" in vendor_lower:
            return "Xiaomi (Phone/IoT)"
        elif "tp-link" in vendor_lower:
            return "TP-Link (Router/AP)"
        elif "intel" in vendor_lower:
            return "PC/Laptop (WiFi)"
        elif "raspberry" in vendor_lower:
            return "Raspberry Pi"
        elif "hikvision" in vendor_lower:
            return "Camera/DVR"
        elif "google" in vendor_lower:
            return "Chromecast/Google Device"
        elif "random" in vendor_lower or "privacy" in vendor_lower:
            return "Mobile Device (Random MAC)"
        elif "vmware" in vendor_lower or "virtualbox" in vendor_lower:
            return "Virtual Machine"
        elif "lenovo" in vendor_lower:
            return "Lenovo PC"
        elif "asus" in vendor_lower or "liteon" in vendor_lower:
            return "Asus/Acer Device"
        elif "foxconn" in vendor_lower or "hon hai" in vendor_lower:
            return "Foxconn Device"

        return "Unknown Device"


if __name__ == "__main__":
    vu = VendorUtils()

    test_macs = [
        "38-fc-98-73-30-d9",
        "48-12-8f-86-62-02",
        "00-23-c1-5f-0a-1f",
        "2c-19-5c-19-53-f5",
        "5c-d8-9e-65-50-30",
        "4a-df-48-80-2d-7a",
        "e8-1e-92-2d-d5-cb",
        "54-af-97-e1-a4-14",
    ]

    print("Test de identificación de fabricantes:\n")
    for mac in test_macs:
        vendor = vu.get_vendor(mac)
        device = vu.get_device_type(mac, vendor)
        print(f"  {mac} -> {vendor:<30} | {device}")
