MALWARE_PATTERNS = {
    'text': [r'<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>', r'javascript:', r'base64,.*eval'],
    'file': ['.exe', '.apk', '.bat', '.scr', '.pif'],
    'image': ['steganography', 'hidden payload']  # Keywords for hypothesis
}
RISK_HIGH = 80
SAFE_MODE_MSG = "Threat detected! Entering SAFE mode."
