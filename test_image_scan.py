#!/usr/bin/env python3
"""Test image scanning with proper SOC logic"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from src.scanner import scan_input, calculate_entropy
from PIL import Image
import io

# Test 1: Create a normal JPEG image
print("=" * 60)
print("TEST 1: Normal JPEG Image")
print("=" * 60)

# Create a simple 100x100 image
img = Image.new('RGB', (100, 100), color='red')
img_bytes = io.BytesIO()
img.save(img_bytes, format='JPEG')
img_bytes.seek(0)
jpeg_data = img_bytes.read()

entropy = calculate_entropy(jpeg_data)
print(f"Image size: {len(jpeg_data)} bytes")
print(f"Entropy: {entropy:.2f}")
print(f"(Note: JPEG compression = high entropy is NORMAL)")

risks, threat_type, detection_rule = scan_input(jpeg_data, 'image')
print(f"\nRisks: {risks}")
print(f"Threat Type: {threat_type}")
print(f"Detection Rule: {detection_rule}")
print(f"Result: {'✓ PASS' if threat_type == 'Normal Input' else '✗ FAIL'}")

# Test 2: Image with embedded executable signature
print("\n" + "=" * 60)
print("TEST 2: Image with Embedded EXE")
print("=" * 60)

# Create fake image with MZ header (executable signature)
malicious_data = b'MZ\x90\x00' + b'\x00' * 1000 + jpeg_data  # MZ header + image
risks, threat_type, detection_rule = scan_input(malicious_data, 'image')

print(f"Risks: {risks}")
print(f"Threat Type: {threat_type}")
print(f"Detection Rule: {detection_rule}")
print(f"Result: {'✓ PASS' if 'Malware' in threat_type else '✗ FAIL'}")

# Test 3: XSS attack
print("\n" + "=" * 60)
print("TEST 3: XSS Attack")
print("=" * 60)

xss_payload = "<script>alert('xss')</script>"
risks, threat_type, detection_rule = scan_input(xss_payload.encode(), 'text')

print(f"Payload: {xss_payload}")
print(f"Risks: {risks}")
print(f"Threat Type: {threat_type}")
print(f"Detection Rule: {detection_rule}")
print(f"Result: {'✓ PASS' if threat_type == 'XSS' else '✗ FAIL'}")

# Test 4: Normal text
print("\n" + "=" * 60)
print("TEST 4: Normal Text")
print("=" * 60)

normal_text = "Hello, this is safe text"
risks, threat_type, detection_rule = scan_input(normal_text.encode(), 'text')

print(f"Text: {normal_text}")
print(f"Risks: {risks}")
print(f"Threat Type: {threat_type}")
print(f"Detection Rule: {detection_rule}")
print(f"Result: {'✓ PASS' if threat_type == 'Normal Input' else '✗ FAIL'}")

print("\n" + "=" * 60)
print("SUMMARY: Image scanning properly separates SIGNAL from VERDICT")
print("  - Normal JPEG = Normal Input (entropy is normal for compression)")
print("  - Embedded EXE = Malware Image (actual proof of malware)")
print("  - XSS = XSS (clear pattern match)")  
print("  - Normal text = Normal Input (no threats)")
print("=" * 60)
