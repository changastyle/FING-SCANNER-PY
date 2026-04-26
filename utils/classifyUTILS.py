#!/usr/bin/env python3
"""
CLASSIFY UTILS - Clasificador heuristico ("AI") basado en reglas para inferir
el tipo de dispositivo a partir de:
- puertos abiertos
- vendor (OUI)
- banners (SSH/HTTP/RTSP)
- OS detectado
- TTL fingerprint

Devuelve un device_type humano-legible y un score de confianza.
"""


# Tipos posibles
TYPE_ROUTER = "Router/Gateway"
TYPE_CAMERA = "IP Camera/NVR"
TYPE_PRINTER = "Printer"
TYPE_NAS = "NAS/Storage"
TYPE_SMART_TV = "Smart TV"
TYPE_SBC = "SBC (Raspberry Pi/etc)"
TYPE_WIN_PC = "Windows PC"
TYPE_LINUX_SERVER = "Linux Server"
TYPE_MAC = "Mac/Apple"
TYPE_MOBILE = "Mobile (iOS/Android)"
TYPE_IOT = "IoT Device"
TYPE_UNKNOWN = "Unknown Device"


def classify(host):
    """
    host: dict con campos (open_ports, vendor, model, os, hostname, mac, is_gateway, deep_extra)
    Retorna (device_type, score, reasons)
    """
    reasons = []
    candidates = {}  # type -> score

    def add(type_, score, reason):
        candidates[type_] = candidates.get(type_, 0) + score
        reasons.append(f"+{score} {type_}: {reason}")

    open_ports = set(host.get('open_ports', []) or [])
    vendor = (host.get('vendor') or '').lower()
    model = (host.get('model') or '').lower()
    os_info = (host.get('os') or '').lower()
    hostname = (host.get('hostname') or '').lower()
    extra = host.get('deep_extra', []) or []
    extra_text = ' '.join(extra).lower() if isinstance(extra, list) else str(extra).lower()

    # --- Reglas Router ---
    if host.get('is_gateway'):
        add(TYPE_ROUTER, 100, "es default gateway")
    if 53 in open_ports:
        add(TYPE_ROUTER, 30, "DNS(53) abierto")
    if 1900 in open_ports and 53 in open_ports:
        add(TYPE_ROUTER, 20, "UPnP+DNS (router caracteristico)")
    if 7547 in open_ports:
        add(TYPE_ROUTER, 40, "TR-069 (gestion remota ISP)")
    if 'router' in model or 'gateway' in model:
        add(TYPE_ROUTER, 50, f"model: {model}")
    if 'mediarouter' in hostname or 'router' in hostname:
        add(TYPE_ROUTER, 30, f"hostname: {hostname}")
    if 'mikrotik' in vendor or 'tp-link' in vendor or 'asus' in vendor or 'd-link' in vendor or 'huawei' in vendor:
        if 53 in open_ports or 80 in open_ports:
            add(TYPE_ROUTER, 20, f"vendor router-like: {vendor}")

    # --- Reglas Camara/NVR ---
    if 554 in open_ports or 8554 in open_ports:
        add(TYPE_CAMERA, 60, "RTSP(554/8554) abierto")
    if 'camera' in model or 'nvr' in model or 'dvr' in model:
        add(TYPE_CAMERA, 50, f"model: {model}")
    if 'hikvision' in vendor or 'dahua' in vendor or 'annke' in vendor or 'axis' in vendor:
        add(TYPE_CAMERA, 30, f"vendor camara: {vendor}")
    if 'isapi' in extra_text:
        add(TYPE_CAMERA, 40, "ISAPI endpoint (Hikvision/Annke)")
    if 'magicbox' in extra_text:
        add(TYPE_CAMERA, 40, "magicBox.cgi (Dahua)")
    if 'onvif' in extra_text:
        add(TYPE_CAMERA, 30, "ONVIF endpoint")

    # --- Printer ---
    if 9100 in open_ports:
        add(TYPE_PRINTER, 70, "JetDirect(9100)")
    if 631 in open_ports:
        add(TYPE_PRINTER, 50, "IPP(631)")
    if 'printer' in model or 'hp' in vendor and 9100 in open_ports:
        add(TYPE_PRINTER, 40, "vendor/model printer")

    # --- NAS ---
    if 'synology' in vendor or 'qnap' in vendor or 'synology' in model or 'qnap' in model:
        add(TYPE_NAS, 70, "vendor NAS")
    if 5000 in open_ports and 5001 in open_ports:
        add(TYPE_NAS, 40, "Synology DSM ports")
    if 'nas' in model:
        add(TYPE_NAS, 40, "model NAS")

    # --- Smart TV ---
    if 'samsung' in vendor and (8001 in open_ports or 8002 in open_ports):
        add(TYPE_SMART_TV, 50, "Samsung+API ports")
    if 'sony' in vendor and 80 in open_ports:
        add(TYPE_SMART_TV, 30, "Sony")
    if 'tizen' in os_info or 'webos' in os_info or 'androidtv' in os_info or 'android tv' in os_info:
        add(TYPE_SMART_TV, 60, f"OS: {os_info}")
    if 'tv' in model.lower():
        add(TYPE_SMART_TV, 40, f"model: {model}")

    # --- SBC ---
    if 'raspberry' in vendor or 'raspberry' in model or 'raspberrypi' in hostname:
        add(TYPE_SBC, 80, "Raspberry Pi")

    # --- Windows PC ---
    if {135, 139, 445}.issubset(open_ports) or {139, 445}.issubset(open_ports):
        add(TYPE_WIN_PC, 60, "SMB+NetBIOS+RPC (Windows clasico)")
    if 3389 in open_ports:
        add(TYPE_WIN_PC, 50, "RDP(3389)")
    if 'windows' in os_info:
        add(TYPE_WIN_PC, 50, f"OS: Windows")
    if hostname.startswith('desktop-') or hostname.startswith('laptop-'):
        add(TYPE_WIN_PC, 30, f"hostname: {hostname}")

    # --- Linux Server ---
    if 22 in open_ports and (80 in open_ports or 443 in open_ports) and 135 not in open_ports:
        add(TYPE_LINUX_SERVER, 40, "SSH+HTTP sin SMB")
    if 'linux' in os_info and 'embedded' not in os_info:
        add(TYPE_LINUX_SERVER, 30, "OS: Linux")
    if 'debian' in os_info or 'ubuntu' in os_info:
        add(TYPE_LINUX_SERVER, 50, f"OS: {os_info}")

    # --- Mac ---
    if 'apple' in vendor:
        add(TYPE_MAC, 50, "vendor Apple")
    if 548 in open_ports:
        add(TYPE_MAC, 60, "AFP(548)")

    # --- Mobile ---
    if 'random mac' in vendor.lower() or 'random' in vendor.lower():
        # MAC aleatoria = movil moderno
        if not open_ports or len(open_ports) <= 1:
            add(TYPE_MOBILE, 60, "MAC aleatoria + sin servicios = movil")
    if 'samsung' in vendor and not open_ports:
        add(TYPE_MOBILE, 30, "Samsung sin puertos = telefono probable")
    if 'huawei' in vendor and not open_ports and not host.get('is_gateway'):
        add(TYPE_MOBILE, 30, "Huawei sin puertos = telefono probable")
    if 'xiaomi' in vendor and not open_ports:
        add(TYPE_MOBILE, 30, "Xiaomi sin puertos = telefono probable")

    # --- IoT ---
    if 1883 in open_ports:
        add(TYPE_IOT, 50, "MQTT(1883)")
    if 'iot' in model or 'smart' in model:
        add(TYPE_IOT, 30, "model IoT")

    # --- Resultado ---
    if not candidates:
        # Si TTL dice algo, ultimo recurso
        if 'router' in os_info or 'cisco' in os_info:
            return TYPE_ROUTER, 20, ["fallback: TTL tipo router"]
        if 'windows' in os_info:
            return TYPE_WIN_PC, 20, ["fallback: TTL tipo Windows"]
        if 'linux' in os_info or 'mac' in os_info or 'android' in os_info or 'ios' in os_info:
            return TYPE_MOBILE, 15, ["fallback: TTL tipo Linux/Mac/movil"]
        return TYPE_UNKNOWN, 0, ["sin info suficiente"]

    # Ordenar por score
    sorted_cands = sorted(candidates.items(), key=lambda x: -x[1])
    top_type, top_score = sorted_cands[0]
    return top_type, top_score, reasons


if __name__ == "__main__":
    # Tests
    samples = [
        {"is_gateway": True, "open_ports": [53, 80], "vendor": "Hikvision"},
        {"open_ports": [80, 443, 554], "vendor": "Annke", "deep_extra": ["isapi 401"]},
        {"open_ports": [22], "os": "linux/unix", "vendor": "Intel Corporate"},
        {"open_ports": [], "vendor": "Random MAC (Privacy)"},
        {"open_ports": [9100, 80], "vendor": "HP"},
    ]
    for s in samples:
        t, score, reasons = classify(s)
        print(f"\n{s}")
        print(f"  -> {t} (score={score})")
        for r in reasons[:3]:
            print(f"     {r}")
