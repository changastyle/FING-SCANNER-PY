#!/usr/bin/env python3
"""
FING-PC Webapp - Flask UI para gestionar dispositivos descubiertos.
Cross-platform: corre en Windows, Linux, Mac y Android (via Termux).

Run:
    python webapp/app.py
Then open: http://localhost:5000
"""

import os
import sys
import json
import threading
from datetime import datetime
from flask import Flask, render_template, request, jsonify, redirect, url_for

# Importar utils del proyecto padre
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.dbUTILS import DBUtils
from utils.classifyUTILS import classify
from utils.exhaustiveUTILS import ExhaustiveUtils


app = Flask(__name__)
db = DBUtils()
exhaustive = ExhaustiveUtils()

# Cache de tareas en background (exhaustive scans)
_tasks = {}
_tasks_lock = threading.Lock()


def fmt_time(ts):
    if not ts:
        return ""
    return datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')


app.jinja_env.filters['fmt_time'] = fmt_time


@app.route('/')
def index():
    networks = db.list_networks()
    selected = request.args.get('network', type=int)

    if not selected and networks:
        selected = networks[0]['id']

    devices = db.list_devices(network_id=selected) if selected else []

    # Aplicar clasificador a cada dispositivo
    for dev in devices:
        host_for_classify = {
            'open_ports': [int(p) for p in (dev.get('last_open_ports') or '').split(',') if p],
            'vendor': dev.get('vendor'),
            'model': dev.get('model'),
            'os': dev.get('os'),
            'hostname': dev.get('last_hostname'),
            'is_gateway': bool(dev.get('is_gateway')),
        }
        dtype, score, _ = classify(host_for_classify)
        dev['inferred_type'] = dtype
        dev['inferred_score'] = score
        dev['display_name'] = dev.get('custom_name') or dev.get('last_hostname') or 'Unknown'

    return render_template('index.html',
                           networks=networks,
                           devices=devices,
                           selected_network=selected)


@app.route('/device/<int:device_id>')
def device_detail(device_id):
    dev = db.get_device(device_id)
    if not dev:
        return "Device not found", 404

    history = db.get_device_history(device_id, limit=10)

    host_for_classify = {
        'open_ports': [int(p) for p in (dev.get('last_open_ports') or '').split(',') if p],
        'vendor': dev.get('vendor'),
        'model': dev.get('model'),
        'os': dev.get('os'),
        'hostname': dev.get('last_hostname'),
        'is_gateway': bool(dev.get('is_gateway')),
    }
    dtype, score, reasons = classify(host_for_classify)
    dev['inferred_type'] = dtype
    dev['inferred_score'] = score
    dev['classify_reasons'] = reasons
    dev['display_name'] = dev.get('custom_name') or dev.get('last_hostname') or 'Unknown'

    # Resultado de exhaustive scan si existe
    task_key = f"exhaustive_{device_id}"
    with _tasks_lock:
        task = _tasks.get(task_key)

    return render_template('device.html',
                           device=dev,
                           history=history,
                           task=task)


@app.route('/api/device/<int:device_id>/name', methods=['POST'])
def update_name(device_id):
    name = request.form.get('name', '').strip()
    db.set_custom_name(device_id, name or None)
    return redirect(request.referrer or url_for('device_detail', device_id=device_id))


@app.route('/api/device/<int:device_id>/notes', methods=['POST'])
def update_notes(device_id):
    notes = request.form.get('notes', '').strip()
    db.set_notes(device_id, notes or None)
    return redirect(url_for('device_detail', device_id=device_id))


@app.route('/api/device/<int:device_id>/exhaustive', methods=['POST'])
def run_exhaustive(device_id):
    dev = db.get_device(device_id)
    if not dev:
        return jsonify({"error": "device not found"}), 404

    ip = dev.get('last_ip')
    if not ip:
        return jsonify({"error": "no IP for device"}), 400

    task_key = f"exhaustive_{device_id}"

    with _tasks_lock:
        if task_key in _tasks and _tasks[task_key].get('status') == 'running':
            return jsonify({"status": "already running"}), 200

        _tasks[task_key] = {
            "status": "running",
            "started_at": datetime.now().isoformat(),
            "ip": ip,
        }

    def worker():
        try:
            result = exhaustive.run_all(ip, timeout=2)
            with _tasks_lock:
                _tasks[task_key] = {
                    "status": "done",
                    "started_at": _tasks[task_key].get("started_at"),
                    "finished_at": datetime.now().isoformat(),
                    "result": result,
                    "ip": ip,
                }
        except Exception as e:
            with _tasks_lock:
                _tasks[task_key] = {
                    "status": "error",
                    "error": str(e),
                    "ip": ip,
                }

    threading.Thread(target=worker, daemon=True).start()
    return redirect(url_for('device_detail', device_id=device_id))


@app.route('/api/task/<task_key>')
def task_status(task_key):
    with _tasks_lock:
        task = _tasks.get(task_key)
    return jsonify(task or {"status": "not_found"})


@app.route('/api/scan/start', methods=['POST'])
def start_scan():
    """Lanza un escaneo en background."""
    if 'scan' in _tasks and _tasks['scan'].get('status') == 'running':
        return jsonify({"status": "already running"})

    _tasks['scan'] = {"status": "running", "started_at": datetime.now().isoformat()}

    def worker():
        try:
            from FING_PY import NetworkScanner
        except ImportError:
            # FING.PY.py tiene el punto, hay que importarlo de forma especial
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "fing_module",
                os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "FING.PY.py")
            )
            fing_module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fing_module)
            NetworkScanner = fing_module.NetworkScanner

        try:
            scanner = NetworkScanner()
            scanner.scan_network()
            scanner.deep_scan_phase()
            # Persistir en DB
            scanner.persist_to_db()
            with _tasks_lock:
                _tasks['scan'] = {
                    "status": "done",
                    "finished_at": datetime.now().isoformat(),
                    "hosts_found": len(scanner.active_hosts),
                }
        except Exception as e:
            import traceback
            with _tasks_lock:
                _tasks['scan'] = {"status": "error", "error": str(e), "trace": traceback.format_exc()}

    threading.Thread(target=worker, daemon=True).start()
    return jsonify({"status": "started"})


@app.route('/scan')
def scan_page():
    with _tasks_lock:
        task = _tasks.get('scan')
    return render_template('scan.html', task=task)


if __name__ == "__main__":
    print("=" * 60)
    print(" FING-PC Webapp")
    print(" Open: http://localhost:5000")
    print(" From phone (same WiFi): http://<this-machine-ip>:5000")
    print("=" * 60)
    app.run(host='0.0.0.0', port=5000, debug=False, threaded=True)
