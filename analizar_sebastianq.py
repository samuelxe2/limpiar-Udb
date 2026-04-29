#!/usr/bin/env python3
"""
Script de Análisis para Cualquier SD Externo - OPTIMIZADO PARA 4 NÚCLEOS
Estrategia: pocos threads pero bien balanceados, prefetch + chunked I/O,
filtrado agresivo antes de leer bytes, sin overhead de sandbox en quick mode.
"""
 
import sys
import logging
import os
import time
import ctypes
import shutil
import glob
import tempfile
from datetime import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed, ProcessPoolExecutor
from typing import Dict
import multiprocessing as mp
 
from src.core.usb_detector import USBDetector
from src.core.sandbox_manager import SandboxManager
from src.core.malware_scanner import MalwareScanner
from src.core.cleaner import Cleaner
from src.core.report_generator import ReportGenerator
from src.utils.logger import setup_logging
from src.utils.config import Config
 
 
# ──────────────────────────────────────────────────────────
#  CONFIGURACIÓN DE RENDIMIENTO  (ajustar si hace falta)
# ──────────────────────────────────────────────────────────
CPU_COUNT    = os.cpu_count() or 2
# Para escalabilidad máxima: usar procesos en lugar de threads
SCAN_WORKERS = CPU_COUNT * 2  # Más workers para paralelismo real
MAX_FILE_MB  = 50          # Archivos >50 MB rara vez contienen malware clásico
QUICK_MODE   = True        # Solo extensiones de riesgo (evita leer .jpg, .mp4…)
ULTRA_QUICK  = False       # Cambiado a False para equilibrio: escanea más pero con límites
MAX_DEPTH    = 3           # Profundidad 3 para buen equilibrio
MAX_TOTAL_FILES = 50000    # Límite total de archivos para evitar escaneos eternos
LIGHT_MODE   = False       # MODO PROFUNDO: análisis completo con YARA + contenido + heurística
USE_MULTIPROCESSING = True  # ESCALABILIDAD: usar procesos en lugar de threads
 
# Extensiones que SIEMPRE se saltan
SKIP_EXTENSIONS = {
    '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.heic',
    '.mp4', '.mkv', '.avi', '.mov', '.mp3', '.flac', '.wav',
    '.zip', '.rar', '.7z', '.tar', '.gz',
    '.pdf', '.docx', '.xlsx', '.pptx',
}
 
# Directorios que SIEMPRE se saltan (case-insensitive)
SKIP_DIRS = {
    'system volume information', '$recycle.bin', 'recycler',
    'windows', 'program files', 'program files (x86)',
    'temp', 'tmp', 'cache', 'thumbnails', 'trash',
    '.trash', '.cache', 'node_modules', '__pycache__',
    'build', 'dist', '.git', '.svn', '.hg',
}
 
# Extensiones de ALTO riesgo — se escanean primero
HIGH_RISK_EXTENSIONS = {
    '.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js',
    '.lnk', '.scr', '.pif', '.com', '.hta', '.wsf', '.inf',
    '.reg', '.msi', '.jar', '.py', '.sh',
}
 
 
# ──────────────────────────────────────────────────────────
#  UTILIDADES
# ──────────────────────────────────────────────────────────
def print_progress_bar(iteration, total, prefix='', suffix='',
                       decimals=1, length=40, fill='█', print_end="\r"):
    pct    = ("{0:." + str(decimals) + "f}").format(100 * (iteration / float(total or 1)))
    filled = int(length * iteration // (total or 1))
    bar    = fill * filled + '-' * (length - filled)
    print(f'\r{prefix} |{bar}| {pct}% {suffix}', end=print_end)
    if iteration == total:
        print()
 
 
def format_size(size_bytes: int) -> str:
    if size_bytes == 0:
        return "0 B"
    names = ["B", "KB", "MB", "GB", "TB"]
    i, s = 0, float(size_bytes)
    while s >= 1024.0 and i < len(names) - 1:
        s /= 1024.0
        i += 1
    return f"{s:.1f} {names[i]}"
 
 
def print_banner():
    print("\n" + "=" * 70)
    print("  USB MALWARE CLEANER  [TURBO · 4 NÚCLEOS]")
    print(f"  Threads de escaneo : {SCAN_WORKERS}  |  Modo rápido : {'SÍ' if QUICK_MODE else 'NO'}")
    print(f"  Tamaño máx. archivo: {MAX_FILE_MB} MB")
    print("=" * 70 + "\n")
 
 
# ──────────────────────────────────────────────────────────
#  PRE-FILTRADO DE ARCHIVOS  (antes de llamar al scanner)
# ──────────────────────────────────────────────────────────
def collect_scan_targets(root: str) -> tuple:
    """
    Recorre el árbol de directorios con LÍMITES INTELIGENTES y devuelve:
      high_priority : ejecutables y scripts (se escanean primero)
      low_priority  : el resto de archivos que sí se escanean

    Archivos en SKIP_EXTENSIONS se descartan completamente.
    Archivos > MAX_FILE_MB se saltan.
    Límite total de archivos para evitar escaneos eternos.
    """
    max_bytes = MAX_FILE_MB * 1_048_576
    high, low = [], []
    dirs_processed = 0
    total_files = 0

    def walk_limited_depth(root_path, max_depth):
        """os.walk con profundidad limitada y límite de archivos"""
        nonlocal total_files
        root_path = Path(root_path)
        dirs_to_process = [(root_path, 0)]  # (path, depth)

        while dirs_to_process and total_files < MAX_TOTAL_FILES:
            current_path, current_depth = dirs_to_process.pop(0)
            if current_depth > max_depth:
                continue

            try:
                entries = list(current_path.iterdir())
            except (OSError, PermissionError):
                continue

            dirs = []
            files = []
            for entry in entries:
                if entry.is_dir():
                    dirs.append(entry)
                elif entry.is_file():
                    files.append(entry)

            # Procesar archivos en este directorio
            for fname in files:
                if total_files >= MAX_TOTAL_FILES:
                    break
                ext = fname.suffix.lower()
                if ext in SKIP_EXTENSIONS:
                    continue
                try:
                    if fname.stat().st_size > max_bytes:
                        continue
                except OSError:
                    continue
                if ext in HIGH_RISK_EXTENSIONS:
                    high.append(fname)
                else:
                    low.append(fname)
                total_files += 1

            # Agregar subdirectorios si no excedemos profundidad y límite
            if current_depth < max_depth and total_files < MAX_TOTAL_FILES:
                for d in dirs:
                    dir_name = d.name
                    if not dir_name.startswith('$') and dir_name not in ('System Volume Information', 'RECYCLER', 'RECYCLED', '$Recycle.Bin',
                                                                       '.git', 'node_modules', '__pycache__', '.vscode', '.idea',
                                                                       'build', 'dist', 'target', 'bin', 'obj', '.DS_Store'):
                        dirs_to_process.append((d, current_depth + 1))

            nonlocal dirs_processed
            dirs_processed += 1
            if dirs_processed % 20 == 0:
                print(f"\r    Indexando archivos... [{dirs_processed} directorios, {total_files} archivos]", end='', flush=True)

    if ULTRA_QUICK:
        walk_limited_depth(root, MAX_DEPTH)
    else:
        # Modo equilibrado: profundidad limitada pero más archivos
        walk_limited_depth(root, MAX_DEPTH)

    print(f"\r    Indexando archivos... [{dirs_processed} directorios, {total_files} archivos] ✓")
    if total_files >= MAX_TOTAL_FILES:
        print(f"    ⚠ Límite alcanzado: máximo {MAX_TOTAL_FILES} archivos. Enfocándose en alto riesgo.")
        # Si límite alcanzado, priorizar solo high
        low.clear()

    return high, low
 
 
def scan_file_standalone(file_path: str, yara_rules_path: str = None) -> Dict:
    """Función independiente para escaneo multiproceso - ANÁLISIS PROFUNDO"""
    result = {
        'file_path': file_path,
        'scan_timestamp': datetime.utcnow().isoformat(),
        'threats_found': [],
        'risk_level': 'low',
        'file_size': 0,
        'analysis': {}
    }

    try:
        if not os.path.exists(file_path):
            result['error'] = 'Archivo no encontrado'
            return result

        file_path_obj = Path(file_path)
        result['file_size'] = file_path_obj.stat().st_size
        ext = file_path_obj.suffix.lower()

        # YARA si disponible
        if yara_rules_path and os.path.exists(yara_rules_path):
            try:
                import yara
                rules = yara.compile(yara_rules_path)
                matches = rules.match(file_path)
                for match in matches:
                    result['threats_found'].append({
                        'type': 'yara_signature',
                        'name': match.rule,
                        'description': f"YARA rule: {match.rule}",
                        'severity': 'high'  # YARA matches are high confidence
                    })
            except Exception:
                pass

        # Análisis por extensión - solo marcar como sospechoso, no de alta prioridad
        dangerous_exts = {'.exe', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse',
                         '.wsf', '.wsh', '.ps1', '.ps1xml', '.ps2', '.psc1',
                         '.msc', '.scr', '.com', '.pif', '.hta', '.cpl', '.jar'}
        if ext in dangerous_exts:
            result['analysis']['suspicious_extension'] = ext
            # NO añadir a threats_found para evitar falsos positivos masivos

        # Análisis de contenido para archivos pequeños (< 10MB)
        if result['file_size'] < 10 * 1024 * 1024 and result['file_size'] > 0:
            try:
                with open(file_path, 'rb') as f:
                    content = f.read(min(1024 * 1024, result['file_size']))  # Leer hasta 1MB

                # Patrones sospechosos en contenido - solo patrones de alto riesgo
                suspicious_patterns = {
                    b'cmd.exe': 'Referencia a cmd.exe',
                    b'powershell': 'Referencia a PowerShell',
                    b'WScript.Shell': 'Uso de WScript',
                    b'CreateObject': 'Creación de objetos COM',
                    b'eval(': 'Uso de eval en JavaScript',
                    b'document.write': 'Escritura en documento (posible XSS)',
                    b'base64': 'Uso de base64 (posible ofuscación)',
                    b'fromCharCode': 'Generación de código desde caracteres',
                    b'unescape': 'Uso de unescape',
                }

                for pattern, desc in suspicious_patterns.items():
                    if pattern in content:
                        # Solo marcar como amenaza si es .exe, .bat, .vbs, .ps1, etc.
                        if ext in {'.exe', '.bat', '.cmd', '.vbs', '.ps1', '.vbe', '.jse', '.hta', '.cpl', '.scr'}:
                            result['threats_found'].append({
                                'type': 'content_pattern',
                                'name': f'Patrón sospechoso: {desc}',
                                'description': f'Encontrado {desc} en contenido del archivo',
                                'severity': 'medium'
                            })

                # Análisis de entropía (archivos empaquetados/encriptados) - solo en executables
                if len(content) > 1000 and ext in {'.exe', '.dll', '.sys'}:
                    entropy = calculate_entropy(content)
                    result['analysis']['entropy'] = entropy
                    if entropy > 7.8:  # Umbral más alto para evitar falsos positivos
                        result['threats_found'].append({
                            'type': 'high_entropy',
                            'name': 'Alta entropía detectada',
                            'description': f'Entropía {entropy:.2f} - posible archivo empaquetado o encriptado',
                            'severity': 'medium'
                        })

                # Análisis específico por tipo
                if ext == '.exe' and len(content) > 64:
                    # Verificar si es PE válido
                    if content[:2] == b'MZ':
                        result['analysis']['is_pe'] = True
                        # Buscar secciones sospechosas
                        if b'.upx' in content or b'UPX' in content:
                            result['threats_found'].append({
                                'type': 'packer_detected',
                                'name': 'Packer UPX detectado',
                                'description': 'Archivo empaquetado con UPX - requiere análisis adicional',
                                'severity': 'high'
                            })
                    else:
                        result['threats_found'].append({
                            'type': 'invalid_pe',
                            'name': 'PE inválido',
                            'description': 'Archivo .exe sin cabecera MZ válida',
                            'severity': 'high'
                        })

                elif ext in ['.vbs', '.ps1']:
                    # Análisis de scripts peligrosos
                    text_content = content.decode('utf-8', errors='ignore').lower()
                    if 'activexobject' in text_content:
                        result['threats_found'].append({
                            'type': 'activex_usage',
                            'name': 'Uso de ActiveX',
                            'description': 'Script usa ActiveX - potencialmente peligroso',
                            'severity': 'high'
                        })
                    if 'wmi' in text_content and 'process' in text_content:
                        result['threats_found'].append({
                            'type': 'wmi_execution',
                            'name': 'Ejecución WMI detectada',
                            'description': 'Script intenta ejecutar procesos via WMI',
                            'severity': 'high'
                        })
                elif ext == '.js' and result['file_size'] > 100000:
                    # Solo archivos JS muy grandes son sospechosos
                    result['threats_found'].append({
                        'type': 'suspicious_js_size',
                        'name': 'JavaScript muy grande',
                        'description': 'Archivo JS >100KB - posible código malicioso embebido',
                        'severity': 'low'
                    })

            except Exception as e:
                result['analysis']['content_error'] = str(e)

        # Análisis de metadatos - DESHABILITADO para evitar falsos positivos
        # Los archivos en USB suelen tener fechas modificadas recientes
        try:
            stat = file_path_obj.stat()
            result['analysis']['modified_time'] = stat.st_mtime
            result['analysis']['created_time'] = stat.st_ctime
        except Exception:
            pass

        # Calcular riesgo basado en severidad
        if result['threats_found']:
            severities = [t.get('severity', 'low') for t in result['threats_found']]
            if 'critical' in severities:
                result['risk_level'] = 'critical'
            elif 'high' in severities:
                result['risk_level'] = 'high'
            elif 'medium' in severities:
                result['risk_level'] = 'medium'
            else:
                result['risk_level'] = 'low'

    except Exception as e:
        result['error'] = str(e)

    return result


def calculate_entropy(data: bytes) -> float:
    """Calcular entropía de Shannon"""
    if not data:
        return 0.0

    entropy = 0.0
    for i in range(256):
        p = data.count(i) / len(data)
        if p > 0:
            entropy -= p * (p.bit_length() - 1)  # Aproximación log2

    return entropy


# ──────────────────────────────────────────────────────────
#  ESCANEO RÁPIDO
# ──────────────────────────────────────────────────────────
def fast_scan(malware_scanner, scan_root: str) -> dict:
    """
    Escaneo en dos fases:
      1. Archivos de alto riesgo  → todos los threads
      2. Archivos de bajo riesgo  → todos los threads
 
    Devuelve el mismo formato que malware_scanner.scan_directory().
    """
    t_start = time.perf_counter()
 
    print("    Indexando archivos...", end='', flush=True)
    high, low = collect_scan_targets(scan_root)
    total = len(high) + len(low)
    print(f" {total} archivos ({len(high)} alto riesgo, {len(low)} resto)")
 
    if total == 0:
        return _empty_scan_result()
 
    infected = []
    scanned  = [0]   # lista para mutación dentro de closure
    update_every = max(1, total // 40)
 
    print_progress_bar(0, total, prefix='    Escaneando:', suffix='...', length=35)
 
    def scan_one(path: Path):
        try:
            if LIGHT_MODE:
                yara_path = str(Path("signatures") / "yara_rules.yar") if Path("signatures/yara_rules.yar").exists() else None
                result = scan_file_standalone(str(path), yara_path)
            else:
                result = malware_scanner.scan_file(str(path))
            scanned[0] += 1
            if scanned[0] % update_every == 0:
                print_progress_bar(scanned[0], total,
                                   prefix='    Escaneando:', suffix='...', length=35)
            if result and result.get('threats_found'):
                return result
        except Exception:
            scanned[0] += 1
        return None
 
    for batch in (high, low):
        if not batch:
            continue
        if USE_MULTIPROCESSING:
            # Paralelismo real con procesos
            yara_path = str(Path("signatures") / "yara_rules.yar") if Path("signatures/yara_rules.yar").exists() else None
            with ProcessPoolExecutor(max_workers=SCAN_WORKERS) as pool:
                futures = [pool.submit(scan_file_standalone, str(path), yara_path) for path in batch]
                for future in as_completed(futures):
                    res = future.result()
                    scanned[0] += 1
                    if scanned[0] % update_every == 0:
                        print_progress_bar(scanned[0], total,
                                           prefix='    Escaneando:', suffix='...', length=35)
                    if res and res.get('threats_found'):
                        infected.append(res)
        else:
            # Threads tradicionales
            with ThreadPoolExecutor(max_workers=SCAN_WORKERS) as pool:
                for res in pool.map(scan_one, batch):
                    if res:
                        infected.append(res)
 
    print_progress_bar(total, total, prefix='    Escaneando:', suffix='Listo', length=35)
 
    elapsed = time.perf_counter() - t_start
    rate    = total / elapsed if elapsed > 0 else 0
 
    return {
        'infected_files': infected,
        'risk_level': _calc_risk(len(infected)),
        'summary': {
            'total_files_scanned': scanned[0],
            'total_threats': sum(len(f.get('threats_found', [])) for f in infected),
            'scan_time_seconds': round(elapsed, 2),
            'files_per_second': round(rate, 1),
        },
        'scan_path': scan_root,
    }
 
 
def _empty_scan_result() -> dict:
    return {
        'infected_files': [],
        'risk_level': 'clean',
        'summary': {
            'total_files_scanned': 0,
            'total_threats': 0,
            'scan_time_seconds': 0,
            'files_per_second': 0,
        },
    }
 
 
def _calc_risk(n: int) -> str:
    if n == 0:   return 'clean'
    if n <= 3:   return 'low'
    if n <= 10:  return 'medium'
    return 'high'
 
 
# ──────────────────────────────────────────────────────────
#  DETECCIÓN DE UNIDADES
# ──────────────────────────────────────────────────────────
def get_removable_drives() -> list:
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    drives  = []
    for i, letter in enumerate('ABCDEFGHIJKLMNOPQRSTUVWXYZ'):
        if not (bitmask & (1 << i)):
            continue
        if letter.upper() == 'C':
            continue
        drive_path = f"{letter}:\\"
        drive_type = ctypes.windll.kernel32.GetDriveTypeW(drive_path)
        if drive_type not in (2, 3, 4, 6):
            continue
        if not os.path.exists(drive_path):
            continue
        try:
            total, _, free = shutil.disk_usage(drive_path)
            vol_buf = ctypes.create_unicode_buffer(256)
            fs_buf  = ctypes.create_unicode_buffer(256)
            ctypes.windll.kernel32.GetVolumeInformationW(
                drive_path, vol_buf, 256, None, None, None, fs_buf, 256)
            drives.append({
                'device_id':   f"{letter}:",
                'volume_name': vol_buf.value or "SD Externo",
                'filesystem':  fs_buf.value or 'FAT32/NTFS',
                'size':        total,
                'free_space':  free,
                'mount_point': drive_path,
            })
        except Exception:
            pass
    return drives
 
 
# ──────────────────────────────────────────────────────────
#  LIMPIEZA DE SANDBOXES VIEJOS
# ──────────────────────────────────────────────────────────
def cleanup_old_sandboxes():
    for pat in [os.path.join(tempfile.gettempdir(), "usb_sandbox_*"), "usb_sandbox_*"]:
        for p in glob.glob(pat):
            try:
                shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else os.remove(p)
            except Exception:
                pass
 
 
# ──────────────────────────────────────────────────────────
#  MAIN
# ──────────────────────────────────────────────────────────
def main():
    try:
        setup_logging(log_level="INFO")
        print_banner()
        config = Config()
 
        usb_detector     = USBDetector()
        sandbox_manager  = SandboxManager()
        malware_scanner  = MalwareScanner(signatures_dir="signatures", config=config)
        cleaner          = Cleaner()
        report_generator = ReportGenerator()
 
        print("Limpiando sandboxes previos...")
        cleanup_old_sandboxes()
 
        # ── Detectar unidades ──────────────────────────────
        print("\n[1/5] Detectando dispositivos SD/USB externos...")
        devices = get_removable_drives()
 
        if not devices:
            print("\n❌ No se encontraron dispositivos SD/USB externos.")
            print("   1. Conecta el dispositivo")
            print("   2. Espera 5-10 segundos")
            print("   3. Ejecuta como ADMINISTRADOR")
            return 1
 
        print(f"\nSe encontraron {len(devices)} dispositivo(s):")
        for i, d in enumerate(devices, 1):
            print(f"  {i}. {d['volume_name']} ({d['mount_point']})  "
                  f"| Total: {format_size(d['size'])}  "
                  f"Libre: {format_size(d['free_space'])}")
 
        if len(devices) > 1:
            print(f"\nSelecciona (1-{len(devices)}) o Enter para todos: ", end='')
            try:
                choice = input().strip()
                if choice.isdigit() and 1 <= int(choice) <= len(devices):
                    devices = [devices[int(choice) - 1]]
                    print(f"✓ Seleccionado: {devices[0]['volume_name']}")
                else:
                    print("Analizando todos.")
            except KeyboardInterrupt:
                print("\nCancelado.")
                return 1
        else:
            print(f"✓ {devices[0]['volume_name']} ({devices[0]['mount_point']})")
 
        # ── Analizar cada dispositivo ──────────────────────
        all_results = []
 
        for idx, device in enumerate(devices, 1):
            print(f"\n{'='*60}")
            print(f"  [{idx}/{len(devices)}] {device['volume_name']} ({device['mount_point']})")
            print(f"{'='*60}")
 
            # Paso 1: Sandbox
            print("\n  [PASO 1/4] Creando entorno aislado...")
            sandbox_path = None
            try:
                sandbox_path = sandbox_manager.create_sandbox(device['mount_point'])
                print(f"  ✓ Sandbox: {sandbox_path}")
            except PermissionError:
                print("  ❌ Sin permisos — ejecuta como ADMINISTRADOR")
                continue
            except UnicodeEncodeError as e:
                print(f"  ⚠ UTF-8: {str(e)[:60]}")
                sandbox_path = getattr(sandbox_manager, 'sandbox_path', None)
            except Exception as e:
                print(f"  ❌ Error sandbox: {str(e)[:80]}")
                continue
 
            if not sandbox_path:
                print("  ❌ No se pudo crear sandbox, saltando dispositivo")
                continue
 
            try:
                scan_root = sandbox_manager.get_sandbox_path(sandbox_path, 'usb_content')
            except Exception:
                scan_root = sandbox_path
 
            # Paso 2: Escaneo
            mode_desc = "ultra-rápido" if ULTRA_QUICK else "equilibrado"
            light_desc = " ligero" if LIGHT_MODE else ""
            mp_desc = " multiproceso" if USE_MULTIPROCESSING else ""
            depth_desc = f", profundidad {MAX_DEPTH}" if not ULTRA_QUICK else ""
            limit_desc = f", máx {MAX_TOTAL_FILES} archivos" if not ULTRA_QUICK else ""
            print(f"\n  [PASO 2/4] Escaneo{mode_desc}{light_desc}{mp_desc} ({SCAN_WORKERS} workers{depth_desc}{limit_desc})...")
 
            try:
                # fast_scan usa scan_file() individualmente si existe
                _ = malware_scanner.scan_file
                scan_results = fast_scan(malware_scanner, scan_root)
            except AttributeError:
                # Fallback: usar scan_directory nativo
                print("  (usando scan_directory nativo del scanner)")
                try:
                    scan_results = malware_scanner.scan_directory(
                        scan_root, quick_mode=QUICK_MODE,
                        max_workers=SCAN_WORKERS,
                        max_file_size_mb=MAX_FILE_MB,
                    )
                except Exception as e:
                    print(f"  ⚠ Fallback a USB directo: {str(e)[:60]}")
                    scan_results = malware_scanner.scan_directory(
                        device['mount_point'], quick_mode=QUICK_MODE,
                        max_workers=SCAN_WORKERS,
                        max_file_size_mb=MAX_FILE_MB,
                    )
 
            summary        = scan_results.get('summary', {})
            infected_files = scan_results.get('infected_files', [])
 
            print(f"\n  📊 Escaneo en {summary.get('scan_time_seconds', 0)}s"
                  f"  ({summary.get('files_per_second', 0)} archivos/s)")
            print(f"     Archivos escaneados : {summary.get('total_files_scanned', 0)}")
            print(f"     Archivos infectados : {len(infected_files)}")
            print(f"     Total amenazas      : {summary.get('total_threats', 0)}")
            print(f"     Nivel de riesgo     : {scan_results.get('risk_level', 'unknown').upper()}")
 
            if infected_files:
                print(f"\n  🚨 Infectados:")
                for fr in infected_files[:10]:
                    fname = Path(fr.get('file_path', '')).name
                    print(f"     ❌ {fname}")
                    for t in fr.get('threats_found', [])[:2]:
                        print(f"        → {t.get('name', 'Unknown')}")
 
            # Paso 3: Limpieza
            cleaning_results = None
            if infected_files:
                print(f"\n  [PASO 3/4] Limpiando {len(infected_files)} archivos...")
                cleaning_results = cleaner.clean_device(scan_results)
                cs = cleaning_results.get('summary', {})
                print(f"  ✓ Cuarentena: {cs.get('files_quarantined', 0)}  "
                      f"Restaurados: {cs.get('files_restored', 0)}  "
                      f"Errores: {cs.get('errors_count', 0)}")
            else:
                print("\n  [PASO 3/4] ✓ Sin amenazas — limpieza omitida")
 
            # Paso 4: Reportes
            print("\n  [PASO 4/4] Generando reportes...")
            json_rep = report_generator.generate_json_report(
                scan_results, cleaning_results, device)
            txt_rep  = report_generator.generate_text_report(
                scan_results, cleaning_results, device)
            sandbox_manager.cleanup_sandbox(sandbox_path)
            print(f"  ✓ JSON: {json_rep}")
            print(f"  ✓ TXT : {txt_rep}")
 
            all_results.append({
                'device':           device,
                'scan_results':     scan_results,
                'cleaning_results': cleaning_results,
                'reports':          {'json': json_rep, 'txt': txt_rep},
            })
 
        # ── Resumen ────────────────────────────────────────
        print("\n" + "=" * 70)
        print("  📊 RESUMEN FINAL")
        print("=" * 70)
 
        total_infected = total_threats = total_cleaned = 0
        for r in all_results:
            d, sc, cl = r['device'], r['scan_results'], r['cleaning_results']
            inf = len(sc.get('infected_files', []))
            thr = sc.get('summary', {}).get('total_threats', 0)
            cln = cl.get('summary', {}).get('files_quarantined', 0) if cl else 0
            sym = "✓" if thr == 0 else "⚠"
            print(f"\n  {sym} {d['volume_name']} ({d['mount_point']})")
            print(f"     Amenazas: {thr}  |  Infectados: {inf}  |  Limpiados: {cln}")
            total_infected += inf
            total_threats  += thr
            total_cleaned  += cln
 
        print(f"\n  {'─'*60}")
        print(f"  Dispositivos analizados : {len(all_results)}")
        print(f"  Total amenazas          : {total_threats}")
        print(f"  Total infectados        : {total_infected}")
        print(f"  Total limpiados         : {total_cleaned}")
        print(f"  {'─'*60}")
 
        if total_infected > 0 and total_cleaned > 0:
            print("\n  🎉 DISPOSITIVOS LIMPIADOS EXITOSAMENTE")
            return 0
        elif total_infected > 0:
            print("\n  ⚠️  Amenazas detectadas pero no eliminadas completamente")
            print("     Considera formatear el disco si persiste el problema")
            return 2
        else:
            print("\n  🎉 TODOS LOS DISPOSITIVOS ESTÁN LIMPIOS")
            return 0
 
    except KeyboardInterrupt:
        print("\n\n❌ Análisis interrumpido")
        return 1
    except Exception as e:
        logging.getLogger(__name__).error(f"Error crítico: {e}")
        print(f"\n❌ ERROR CRÍTICO: {e}")
        return 1
 
 
if __name__ == "__main__":
    sys.exit(main())