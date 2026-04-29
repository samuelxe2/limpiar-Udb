"""
USB Detector Module
Detección y análisis seguro de dispositivos USB
"""

import os
import logging
import platform
import subprocess
from pathlib import Path
from typing import List, Dict, Optional
import psutil


class USBDetector:
    """Clase para detectar y analizar dispositivos USB conectados"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.system = platform.system()
        
    def get_usb_devices(self) -> List[Dict]:
        """
        Obtener lista de dispositivos USB conectados
        
        Returns:
            List[Dict]: Lista de dispositivos USB con información detallada
        """
        devices = []
        
        try:
            if self.system == "Windows":
                devices = self._get_windows_usb_devices()
            elif self.system == "Linux":
                devices = self._get_linux_usb_devices()
            else:
                self.logger.warning(f"Sistema operativo no soportado: {self.system}")
                
        except Exception as e:
            self.logger.error(f"Error al detectar dispositivos USB: {e}")
            
        return devices
    
    def _get_windows_usb_devices(self) -> List[Dict]:
        """Detectar dispositivos USB en Windows"""
        devices = []
        
        try:
            # Usar WMIC para obtener información de discos
            result = subprocess.run([
                'wmic', 'logicaldisk', 'where', 'drivetype=2',
                'get', 'deviceid,volumename,filesystem,size,freespace',
                '/format:csv'
            ], capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')[1:]  # Saltar cabecera
                
                for line in lines:
                    if line.strip():
                        parts = line.split(',')
                        if len(parts) >= 5:
                            device_info = {
                                'device_id': parts[1].strip(),
                                'volume_name': parts[2].strip() if parts[2].strip() else 'Sin nombre',
                                'filesystem': parts[3].strip(),
                                'size': int(parts[4].strip()) if parts[4].strip() else 0,
                                'free_space': int(parts[5].strip()) if parts[5].strip() else 0,
                                'mount_point': parts[1].strip() + '\\',
                                'system': 'Windows'
                            }
                            devices.append(device_info)
                            
        except subprocess.TimeoutExpired:
            self.logger.error("Timeout al ejecutar WMIC")
        except Exception as e:
            self.logger.error(f"Error en detección Windows: {e}")
            
        return devices
    
    def _get_linux_usb_devices(self) -> List[Dict]:
        """Detectar dispositivos USB en Linux"""
        devices = []
        
        try:
            # Buscar dispositivos USB montados
            partitions = psutil.disk_partitions()
            
            for partition in partitions:
                # Verificar si es un dispositivo USB (typical USB mount points)
                if '/media/' in partition.mountpoint or '/mnt/' in partition.mountpoint:
                    try:
                        usage = psutil.disk_usage(partition.mountpoint)
                        device_info = {
                            'device_id': partition.device,
                            'volume_name': partition.mountpoint.split('/')[-1],
                            'filesystem': partition.fstype,
                            'size': usage.total,
                            'free_space': usage.free,
                            'mount_point': partition.mountpoint,
                            'system': 'Linux'
                        }
                        devices.append(device_info)
                    except PermissionError:
                        self.logger.warning(f"Sin permisos para acceder a {partition.mountpoint}")
                        
        except Exception as e:
            self.logger.error(f"Error en detección Linux: {e}")
            
        return devices
    
    def get_device_info(self, mount_point: str) -> Optional[Dict]:
        """
        Obtener información detallada de un dispositivo específico
        
        Args:
            mount_point (str): Punto de montaje del dispositivo
            
        Returns:
            Optional[Dict]: Información del dispositivo o None
        """
        devices = self.get_usb_devices()
        
        for device in devices:
            if device['mount_point'] == mount_point:
                return device
                
        return None
    
    def is_removable_device(self, mount_point: str) -> bool:
        """
        Verificar si un dispositivo es removible (USB)
        
        Args:
            mount_point (str): Punto de montaje a verificar
            
        Returns:
            bool: True si es un dispositivo removible
        """
        try:
            if self.system == "Windows":
                # Verificar mediante WMIC
                mount_clean = mount_point.rstrip("\\")
                result = subprocess.run([
                    'wmic', 'logicaldisk', 'where',
                    f'deviceid="{mount_clean}"',
                    'get', 'drivetype', '/value'
                ], capture_output=True, text=True, timeout=10)
                
                return '2' in result.stdout  # 2 = Removable disk
                
            elif self.system == "Linux":
                # En Linux, verificar si está en puntos de montaje típicos de USB
                return '/media/' in mount_point or '/mnt/' in mount_point
                
        except Exception as e:
            self.logger.error(f"Error al verificar dispositivo removible: {e}")
            
        return False
    
    def safely_mount_device(self, device_path: str, mount_point: str, read_only: bool = True) -> bool:
        """
        Montar un dispositivo de forma segura (solo lectura por defecto)
        
        Args:
            device_path (str): Ruta del dispositivo
            mount_point (str): Punto de montaje
            read_only (bool): Si debe montarse en modo solo lectura
            
        Returns:
            bool: True si el montaje fue exitoso
        """
        try:
            if self.system == "Linux":
                # Crear punto de montaje si no existe
                os.makedirs(mount_point, exist_ok=True)
                
                # Opciones de montaje seguro
                mount_options = ['ro'] if read_only else ['rw']
                mount_options.extend(['noexec', 'nodev', 'nosuid'])
                
                result = subprocess.run([
                    'mount', '-o', ','.join(mount_options), device_path, mount_point
                ], capture_output=True, text=True, timeout=30)
                
                if result.returncode == 0:
                    self.logger.info(f"Dispositivo montado en modo {'lectura' if read_only else 'lectura/escritura'}: {mount_point}")
                    return True
                else:
                    self.logger.error(f"Error al montar dispositivo: {result.stderr}")
                    
            elif self.system == "Windows":
                # En Windows, no podemos controlar el montaje directamente
                # Pero podemos verificar que el dispositivo esté accesible
                if os.path.exists(device_path):
                    self.logger.info(f"Dispositivo accesible: {device_path}")
                    return True
                    
        except Exception as e:
            self.logger.error(f"Error al montar dispositivo: {e}")
            
        return False
    
    def unmount_device(self, mount_point: str) -> bool:
        """
        Desmontar un dispositivo de forma segura
        
        Args:
            mount_point (str): Punto de montaje a desmontar
            
        Returns:
            bool: True si el desmontaje fue exitoso
        """
        try:
            if self.system == "Linux":
                result = subprocess.run(['umount', mount_point], capture_output=True, text=True, timeout=30)
                
                if result.returncode == 0:
                    self.logger.info(f"Dispositivo desmontado: {mount_point}")
                    return True
                else:
                    self.logger.error(f"Error al desmontar dispositivo: {result.stderr}")
                    
            elif self.system == "Windows":
                # En Windows, no hay desmontaje directo necesario
                self.logger.info(f"Dispositivo desconectado de forma segura: {mount_point}")
                return True
                
        except Exception as e:
            self.logger.error(f"Error al desmontar dispositivo: {e}")
            
        return False