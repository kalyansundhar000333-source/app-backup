import re
import base64

def fix_input(data, threats):
    """
    Fix/sanitize malicious input.
    
    For text: Remove malicious code patterns
    For images/binary: Return original (cannot be "fixed" - must be quarantined)
    """
    
    # If threats include image malware, return original for quarantine
    threats_str = str(threats).lower()
    
    if any(term in threats_str for term in ['embedded', 'entropy', 'steganography', 'malware image', 'lsb']):
        # Binary malware cannot be "fixed" - return original for quarantine
        if isinstance(data, bytes):
            return data
        else:
            return data.encode('utf-8') if isinstance(data, str) else data
    
    # For text data - remove malicious patterns
    fixed = data
    
    # Convert bytes to string if needed
    if isinstance(fixed, bytes):
        try:
            fixed = fixed.decode('utf-8', errors='replace')
        except:
            # If cannot decode, return as-is (binary data)
            return data
    
    # Remove script tags
    if "script" in threats_str:
        fixed = re.sub(r'<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>', '', fixed, flags=re.IGNORECASE)
    
    # Strip eval(base64...)
    if "base64" in threats_str:
        fixed = re.sub(r'base64,.*eval', '', fixed)
    
    # Strip SQL injection patterns
    if "sql" in threats_str:
        fixed = re.sub(r"('\s*or\s*'1'\s*=\s*'1)", "", fixed, flags=re.IGNORECASE)
        fixed = re.sub(r"(UNION.*SELECT|DROP.*TABLE|INSERT INTO)", "", fixed, flags=re.IGNORECASE)
    
    # Return as bytes
    if isinstance(fixed, str):
        fixed = fixed.encode('utf-8')
    
    return fixed
