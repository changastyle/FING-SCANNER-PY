# FING-PC Webapp

UI web para gestionar dispositivos descubiertos. Cross-platform (Windows / Linux / Mac / Android via Termux).

## Cómo ejecutar

### Windows / Linux / Mac

```bash
# Instalar dependencias (una vez)
pip install -r requirements.txt

# Lanzar webapp
python webapp/app.py
```

Abrir en el navegador: http://localhost:5000

### Android (Termux)

```bash
pkg install python git
git clone <tu-repo>
cd FING-PC
pip install -r requirements.txt
python webapp/app.py
```

Luego abrir Chrome/Firefox en el mismo dispositivo: http://localhost:5000

### Acceder desde otro dispositivo en la LAN

La webapp escucha en `0.0.0.0:5000`. Desde otro equipo (móvil, laptop) en la misma red:

    http://<IP-de-la-PC>:5000

## Funcionalidades

- **Lista de dispositivos** por red, con clasificación heurística (Router, Cámara, PC, Móvil, etc.)
- **Detalle de dispositivo** con info histórica, vendor, OS, modelo, puertos
- **Nombre custom y notas** para cada dispositivo (persistido en SQLite)
- **Pruebas exhaustivas on-demand**: UDP scan, ICMP, ARP, TCP full, nmap -A
- **Lanzar escaneo completo** desde la web
- **Razones de clasificación** visibles (qué reglas se aplicaron)

## Arquitectura

```
FING-PC/
├── FING.PY.py           # Scanner CLI (genera datos)
├── fingpc.db            # SQLite (auto-creada)
├── utils/
│   ├── dbUTILS.py       # Persistencia
│   ├── classifyUTILS.py # Heurísticas (router, cámara, etc.)
│   ├── exhaustiveUTILS.py  # Pruebas profundas (UDP, ICMP, etc.)
│   ├── deepUTILS.py     # Deep scan en fase 2 del CLI
│   └── ... (otros)
└── webapp/
    ├── app.py           # Flask app
    └── templates/       # HTML (Tailwind)
```

## Flujo

1. Ejecutar `python FING.PY.py` (CLI) escanea, clasifica y persiste en `fingpc.db`
2. Ejecutar `python webapp/app.py` abre la UI
3. Desde la UI: ver lista, ponerle nombre a equipos, ejecutar pruebas exhaustivas
4. También desde la UI se puede lanzar un nuevo escaneo (botón "Escanear")

## Notas

- DB queda en `fingpc.db` en la raíz del proyecto
- nmap es opcional pero da mucha más info en pruebas exhaustivas
- Todo cross-platform usando solo stdlib + flask + zeroconf/upnpclient (opcionales)
