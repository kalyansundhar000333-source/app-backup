import re
import os
import io
import math
from PIL import Image
from PIL.ExifTags import TAGS

# Import config from parent directory
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

def calculate_entropy(data):
    """Calculate Shannon entropy to detect high-entropy (compressed/encrypted) data"""
    if not data:
        return 0
    
    entropy = 0
    for x in range(256):
        p_x = data.count(bytes([x])) / len(data)
        if p_x > 0:
            entropy += -p_x * math.log2(p_x)
    return entropy

def scan_binary_signatures(data):
    """Check for embedded malware signatures"""
    risks = []
    threat_type = None
    detection_rule = None
    
    # Check for MZ header (Windows executable)
    if b'MZ' in data[:2] or b'MZ' in data:
        risks.append("Embedded Windows executable detected")
        threat_type = "Malware Image (Embedded EXE)"
        detection_rule = "MZ Binary Signature"
        return risks, threat_type, detection_rule, 80
    
    # Check for ZIP/JAR signatures
    if b'PK\x03\x04' in data:
        risks.append("Embedded archive/APK detected")
        threat_type = "Malware Image (Embedded APK)"
        detection_rule = "PK Archive Signature"
        return risks, threat_type, detection_rule, 70
    
    # Check for ELF executable (Linux)
    if b'\x7fELF' in data:
        risks.append("Embedded Linux executable detected")
        threat_type = "Malware Image (Embedded ELF)"
        detection_rule = "ELF Binary Signature"
        return risks, threat_type, detection_rule, 75
    
    return [], None, None, 0

def scan_input(input_data, input_type):
    risks = []
    threat_classifications = []
    detection_rules = []
    risk_score = 0
    
    if input_type == 'text':
        # Convert to string if bytes
        if isinstance(input_data, bytes):
            text_data = input_data.decode('utf-8', errors='replace')
        else:
            text_data = input_data
        
        # Pattern-based classification mapping
        threat_patterns = {
            'XSS': [r'<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>', r'javascript:', r'onerror\s*=', r'onload\s*='],
            'SQL Injection': [r"'\s*or\s*'1'\s*=\s*'1", r'UNION.*SELECT', r'DROP.*TABLE', r'INSERT INTO'],
            'Steganography': [r'base64,.*eval', r'eval\s*\('],
        }
        
        for threat_type, patterns in threat_patterns.items():
            for pattern in patterns:
                if re.search(pattern, text_data, re.IGNORECASE):
                    if threat_type not in threat_classifications:
                        threat_classifications.append(threat_type)
                    risks.append(f"Malicious {pattern}")
                    detection_rules.append(f"{threat_type} Pattern Match")
                    risk_score = max(risk_score, 20 if threat_type == 'XSS' else 40)
                    break
        
        if not risks:
            threat_classifications.append('Normal Input')
    
    elif input_type == 'file':
        try:
            try:
                import magic
                mime = magic.from_buffer(input_data[:2048], mime=True)
            except ImportError:
                mime = ''
            
            # Check file extension
            ext = ''
            if isinstance(input_data, bytes):
                try:
                    decoded = input_data.decode('utf-8', errors='replace')[:100]
                except:
                    decoded = str(input_data)[:100]
            else:
                decoded = str(input_data)[:100]
            
            ext = os.path.splitext(decoded)[1].lower()
            
            if any(f in mime.lower() or f in ext for f in ['.exe', '.apk', '.bat', '.scr', '.pif']):
                risks.append("Dangerous file type")
                threat_classifications.append('Malware Upload')
                detection_rules.append("Executable File Type Detected")
                risk_score = 70
            else:
                threat_classifications.append('Normal Input')
        except Exception as e:
            risks.append(f"File scan error: {str(e)}")
            threat_classifications.append('Unknown')
    
    elif input_type == 'image':
        """SOC-grade image scanning: Signal ≠ Verdict"""
        try:
            if isinstance(input_data, bytes):
                image_data = input_data
            else:
                image_data = input_data.encode() if isinstance(input_data, str) else input_data
            
            # STEP 1: Check for embedded executables (CONFIRMED THREAT)
            sig_risks, sig_threat, sig_rule, sig_risk = scan_binary_signatures(image_data)
            if sig_risks:  # Found actual malware
                risks.extend(sig_risks)
                threat_classifications.append(sig_threat)
                detection_rules.append(sig_rule)
                risk_score = sig_risk  # HIGH: 70-80 (confirmed)
            else:
                # STEP 2: Valid image = check for suspects
                try:
                    img = Image.open(io.BytesIO(image_data))
                    
                    # Entropy analysis - HIGH entropy in JPEG/PNG is NORMAL (they're compressed)
                    ent = calculate_entropy(image_data)
                    entropy_signal = "High Entropy (Compressed)" if ent > 7.5 else "Normal Entropy"
                    
                    # Large file - possible stego, but not proof
                    size_signal = "Large File (>5MB)" if len(image_data) > 5_000_000 else "Normal Size"
                    
                    # Check EXIF
                    exif = {TAGS.get(k): v for k, v in img.getexif().items() if v}
                    exif_signal = "Suspicious EXIF" if any(kw.lower() in str(exif).lower() for kw in ['steganography', 'hidden']) else "Normal EXIF"
                    
                    # VERDICT: Normal image unless multiple signals present
                    signals = [s for s in [entropy_signal, size_signal, exif_signal] if "Suspicious" in s or "Large" in s]
                    
                    if len(signals) >= 2:
                        # Multiple suspicious signals = Steganography suspected
                        threat_classifications.append('Steganography')
                        detection_rules.append("Entropy + Size Heuristic (Suspected)")
                        risk_score = 45  # MEDIUM: Suspicious but not confirmed
                        risks.append("Multiple steganography indicators detected")
                    else:
                        # No significant signals = normal image
                        threat_classifications.append('Normal Input')
                        detection_rules.append("Valid Image - No Threats")
                        risk_score = 0
                        
                except Exception:
                    threat_classifications.append('Normal Input')
                    detection_rules.append("Valid Image - No Threats")
                    risk_score = 0
                    
        except Exception as e:
            threat_classifications.append('Unknown')
            detection_rules.append("File Parse Error")
            risks.append("Invalid image")
            risk_score = 10
    
    threat_type = threat_classifications[0] if threat_classifications else 'Unknown'
    detection_rule = detection_rules[0] if detection_rules else 'General Pattern Match'
    
    return risks, threat_type, detection_rule
