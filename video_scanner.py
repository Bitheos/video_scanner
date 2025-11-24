import os
import subprocess
import json
import hashlib
from pathlib import Path
import platform

class MacVideoSecurityScanner:
    def __init__(self):
        self.suspicious_keywords = [
            'javascript:', 'vbscript:', 'onload=', 'onerror=',
            'eval(', 'exec(', 'system(', 'cmd.exe', 'powershell',
            'wscript.', 'cscript.', 'mshta.', 'regsvr32.',
            'schtasks', 'certutil', 'bitsadmin', '<script>',
            'base64_', 'fromcharcode', 'charCodeAt',
            'osascript', 'bash -c', 'zsh -c', 'launchctl',  # Comandos macOS
            'open -a', 'curl | bash', 'wget | sh'           # Patrones macOS
        ]
        
        # Verificar si estamos en macOS
        self.is_macos = platform.system() == 'Darwin'
        
    def check_dependencies(self):
        """Verifica e instala dependencias necesarias en macOS"""
        missing_deps = []
        
        # Verificar FFmpeg
        try:
            subprocess.run(['ffmpeg', '-version'], capture_output=True, check=True)
        except (subprocess.CalledProcessError, FileNotFoundError):
            missing_deps.append('ffmpeg')
        
        # Verificar ExifTool
        try:
            subprocess.run(['exiftool', '-ver'], capture_output=True, check=True)
        except (subprocess.CalledProcessError, FileNotFoundError):
            missing_deps.append('exiftool')
        
        if missing_deps:
            print("❌ Dependencias faltantes:")
            for dep in missing_deps:
                print(f"   - {dep}")
            print("\n📦 Instalar con:")
            if self.is_macos:
                print("   brew install ffmpeg exiftool")
            return False
        return True
    
    def deep_metadata_scan(self, file_path):
        """Escaneo profundo de metadatos para macOS"""
        try:
            cmd = ['exiftool', '-json', file_path]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                metadata = json.loads(result.stdout)[0]
                findings = []
                
                for key, value in metadata.items():
                    if isinstance(value, str):
                        value_lower = value.lower()
                        # Buscar patrones sospechosos
                        for keyword in self.suspicious_keywords:
                            if keyword in value_lower:
                                findings.append({
                                    'field': key,
                                    'value': value[:100] + '...' if len(value) > 100 else value,
                                    'threat': keyword
                                })
                
                return findings
            return []
        except Exception as e:
            return [f"Error en escaneo: {str(e)}"]
    
    def mac_specific_checks(self, file_path):
        """Verificaciones específicas para macOS"""
        mac_findings = []
        
        try:
            # Verificar tipo MIME real
            cmd = ['file', '--mime-type', '-b', file_path]
            result = subprocess.run(cmd, capture_output=True, text=True)
            mime_type = result.stdout.strip()
            
            if 'video/' not in mime_type and 'audio/' not in mime_type:
                mac_findings.append(f"Tipo MIME sospechoso: {mime_type}")
            
            # Verificar permisos de ejecución (peligrosos en macOS)
            file_stat = os.stat(file_path)
            if file_stat.st_mode & 0o111:  # Si tiene permisos de ejecución
                mac_findings.append("⚠️  Archivo tiene permisos de ejecución")
            
            # Verificar atributos extendidos (común en macOS para malware)
            cmd_xattr = ['xattr', file_path]
            result_xattr = subprocess.run(cmd_xattr, capture_output=True, text=True)
            if result_xattr.returncode == 0 and result_xattr.stdout.strip():
                attributes = result_xattr.stdout.strip().split('\n')
                mac_findings.append(f"Atributos extendidos encontrados: {attributes}")
                
        except Exception as e:
            mac_findings.append(f"Error en verificación macOS: {str(e)}")
        
        return mac_findings
    
    def hex_analysis(self, file_path, sample_size=1024):
        """Análisis hexadecimal adaptado para macOS"""
        suspicious_patterns = []
        
        with open(file_path, 'rb') as f:
            # Leer cabecera
            header = f.read(512)
            header_hex = header.hex()
            
            # Buscar firmas de ejecutables (incluyendo macOS)
            executable_signatures = [
                '4d5a',          # MZ header (EXE Windows)
                '5a4d',          # ZM header (alternativo EXE)
                '7f454c46',      # ELF (Linux)
                '2321',          # Shebang (#!)
                'cafebabe',      # Universal Binary (macOS antiguo)
                'cffaedfe',      # Mach-O 64-bit (macOS)
                'feedface',      # Mach-O 32-bit (macOS)
                'feedfacf',      # Mach-O 64-bit reverse (macOS)
            ]
            
            for sig in executable_signatures:
                if sig in header_hex:
                    suspicious_patterns.append(f"Posible ejecutable detectado: {sig}")
            
            # Buscar al final del archivo
            f.seek(-min(os.path.getsize(file_path), 8192), os.SEEK_END)
            footer = f.read(8192)
            footer_text = footer.decode('latin-1', errors='ignore')
            
            for keyword in self.suspicious_keywords:
                if keyword in footer_text.lower():
                    suspicious_patterns.append(f"Código sospechoso al final: {keyword}")
        
        return suspicious_patterns
    
    def clean_video_file(self, file_path, output_path=None):
        """Limpia el video eliminando metadatos - optimizado para macOS"""
        if not output_path:
            name, ext = os.path.splitext(file_path)
            output_path = f"{name}_secured{ext}"
        
        # Comando FFmpeg optimizado para macOS
        cmd = [
            'ffmpeg',
            '-i', file_path,
            '-map_metadata', '-1',      # Eliminar todos los metadatos
            '-map_chapters', '-1',      # Eliminar capítulos
            '-fflags', '+genpts',       # Regenerar timestamps
            '-c:v', 'libx264',          # Recompresión para eliminar datos ocultos
            '-c:a', 'aac',              # Recompresión de audio
            '-preset', 'fast',
            '-crf', '23',
            '-movflags', '+faststart',  # Optimización para streaming
            '-y',                       # Sobrescribir
            output_path
        ]
        
        try:
            # Ejecutar y capturar output correctamente
            result = subprocess.run(cmd, check=True, capture_output=True, text=True)
            
            # Limpiar atributos extendidos de macOS en el nuevo archivo
            self.clean_mac_attributes(output_path)
            
            return output_path
        except subprocess.CalledProcessError as e:
            print(f"Error en limpieza: {e.stderr}")
            return None
    
    def clean_mac_attributes(self, file_path):
        """Elimina atributos extendidos de macOS"""
        try:
            cmd = ['xattr', '-c', file_path]  # Limpiar todos los atributos
            subprocess.run(cmd, check=True, capture_output=True)
        except Exception as e:
            print(f"Advertencia: No se pudieron limpiar atributos: {e}")
    
    def full_scan(self, file_path):
        """Escaneo completo adaptado para macOS"""
        if not self.is_macos:
            print("⚠️  Este scanner está optimizado para macOS")
        
        print(f"🚨 ESCANEANDO EN macOS: {file_path}")
        print("=" * 50)
        
        if not os.path.exists(file_path):
            print("❌ Archivo no encontrado")
            return None
        
        results = {
            'file_info': {},
            'metadata_threats': [],
            'hex_threats': [],
            'mac_specific_findings': [],
            'recommendations': []
        }
        
        # Información básica del archivo
        file_stats = os.stat(file_path)
        results['file_info'] = {
            'size': file_stats.st_size,
            'extension': Path(file_path).suffix,
            'permissions': oct(file_stats.st_mode)[-3:]
        }
        
        # Escaneo de metadatos
        print("📋 Analizando metadatos...")
        metadata_threats = self.deep_metadata_scan(file_path)
        results['metadata_threats'] = metadata_threats
        
        # Análisis hexadecimal
        print("🔍 Análisis hexadecimal...")
        hex_threats = self.hex_analysis(file_path)
        results['hex_threats'] = hex_threats
        
        # Verificaciones específicas de macOS
        print("🍎 Verificaciones macOS...")
        mac_findings = self.mac_specific_checks(file_path)
        results['mac_specific_findings'] = mac_findings
        
        # Generar recomendaciones
        all_threats = metadata_threats + hex_threats + mac_findings
        if all_threats:
            results['recommendations'].append("❌ SE DETECTARON AMENAZAS - Limpiar archivo inmediatamente")
            results['recommendations'].append("Usar la función clean_video_file()")
        else:
            results['recommendations'].append("✅ Archivo aparentemente seguro")
        
        # Recomendación adicional para macOS
        results['recommendations'].append("💡 En macOS, usa 'Quick Look' (espacio) para previsualizar sin riesgo")
        
        # Mostrar resultados
        self.display_results(results)
        return results
    
    def display_results(self, results):
        """Muestra los resultados del escaneo en macOS"""
        print(f"📊 Tamaño del archivo: {results['file_info']['size']} bytes")
        print(f"📁 Extensión: {results['file_info']['extension']}")
        print(f"🔐 Permisos: {results['file_info']['permissions']}")
        
        print("\n🚨 AMENAZAS EN METADATOS:")
        for threat in results['metadata_threats']:
            print(f"   • {threat['field']}: {threat['threat']}")
        
        print("\n🔍 AMENAZAS EN DATOS BINARIOS:")
        for threat in results['hex_threats']:
            print(f"   • {threat}")
        
        print("\n🍎 HALLAZGOS ESPECÍFICOS macOS:")
        for finding in results['mac_specific_findings']:
            print(f"   • {finding}")
        
        print("\n💡 RECOMENDACIONES:")
        for rec in results['recommendations']:
            print(f"   • {rec}")

# Uso del scanner mejorado para macOS
def main():
    scanner = MacVideoSecurityScanner()
    
    # Verificar dependencias primero
    if not scanner.check_dependencies():
        print("\n❌ Instala las dependencias faltantes y vuelve a ejecutar")
        return
    
    # Escanear un video (puedes cambiar el path)
    video_file = input("Ingresa la ruta del video a escanear: ").strip().replace('\\', '')
    
    # Limpiar comillas si las usó al pegar
    video_file = video_file.strip('"\'')
    
    if os.path.exists(video_file):
        results = scanner.full_scan(video_file)
        
        # Si hay amenazas, ofrecer limpiar
        if results and (results['metadata_threats'] or results['hex_threats'] or results['mac_specific_findings']):
            respuesta = input("\n¿Quieres limpiar el archivo? (s/n): ").lower()
            if respuesta in ['s', 'si', 'y', 'yes']:
                clean_file = scanner.clean_video_file(video_file)
                if clean_file:
                    print(f"\n✅ Archivo limpiado: {clean_file}")
                    
                    # Verificar el archivo limpio
                    print("\n🔍 Verificando archivo limpio...")
                    scanner.full_scan(clean_file)
    else:
        print("❌ Archivo no encontrado. Verifica la ruta.")

if __name__ == "__main__":
    main()