from .scanner import scan_input
from .fixer import fix_input
from .db import log_event
import os
import sys
import time

# Import config from parent directory
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

def get_dynamic_risk_score(threat_type, base_risk, repeat_count=1):
    """Calculate dynamic risk score based on threat type and base scan risk"""
    # Don't override scanner's specific risk assessments for malware
    if base_risk > 0:
        repeat_penalty = max(0, min(20, (repeat_count - 1) * 10))
        return min(100, base_risk + repeat_penalty)
    
    # Fallback to threat type scoring
    threat_scores = {
        'XSS': 20,
        'SQL Injection': 40,
        'Malware Upload': 70,
        'Steganography': 50,
        'Malware Image (Steganography)': 60,
        'Malware Image (Embedded EXE)': 80,
        'Malware Image (Embedded APK)': 70,
        'Malware Image (Embedded ELF)': 75,
        'Brute Force': 60,
        'Normal Input': 0,
        'Unknown': 10
    }
    
    base_score = threat_scores.get(threat_type, 10)
    repeat_penalty = max(0, min(20, (repeat_count - 1) * 10))
    return min(100, base_score + repeat_penalty)

def process_input(input_data, input_type, ip_address='', user_agent='', request_method='POST', endpoint='/'):
    start_time = time.time()
    
    # Step 1: Scan with enhanced binary analysis
    scan_result = scan_input(input_data, input_type)
    
    # Handle 4-tuple response (risks, threat_type, detection_rule, base_risk)
    if isinstance(scan_result, tuple) and len(scan_result) == 4:
        threats, threat_type, detection_rule, base_risk = scan_result
    elif isinstance(scan_result, tuple) and len(scan_result) == 3:
        threats, threat_type, detection_rule = scan_result
        base_risk = len(threats) * 20 if threats else 0
    else:
        threats = scan_result if isinstance(scan_result, list) else [scan_result]
        threat_type = 'Unknown'
        detection_rule = 'General Pattern Match'
        base_risk = len(threats) * 20 if threats else 0
    
    # Calculate dynamic risk score
    risk_score = get_dynamic_risk_score(threat_type, base_risk)
    
    # Clean input (no threats)
    if not threats or risk_score == 0:
        status = "RESOLVED"
        action_applied = "No threat detected"
        milliseconds = int((time.time() - start_time) * 1000)
        log_event("CLEAN", [], 0, fixed_time=True, solution="Clean input",
                 status=status, threat_type=threat_type, ip_address=ip_address,
                 user_agent=user_agent, request_method=request_method, endpoint=endpoint,
                 action_applied=action_applied, raw_payload=str(input_data)[:200],
                 sanitized_payload=str(input_data)[:200], detection_rule=detection_rule,
                 milliseconds_to_fix=milliseconds)
        return "SAFE", "Input verified safe!", input_data
    
    # HIGH RISK - Block immediately
    if risk_score > config.RISK_HIGH:
        status = "DETECTED"
        action_applied = "Request blocked - High risk threat"
        milliseconds = int((time.time() - start_time) * 1000)
        log_event("HIGH_RISK", threats, risk_score, solution="Blocked", status=status, threat_type=threat_type,
                 ip_address=ip_address, user_agent=user_agent, request_method=request_method,
                 endpoint=endpoint, action_applied=action_applied,
                 raw_payload=str(input_data)[:200], detection_rule=detection_rule,
                 milliseconds_to_fix=milliseconds)
        return "SAFE_MODE", config.SAFE_MODE_MSG, None
    
    # MEDIUM RISK - Analyze and fix
    status = "ANALYZING"
    fixed_data = fix_input(input_data, threats)
    time.sleep(0.15)  # Simulate analysis time
    
    # Step 3: Re-test after fix
    re_scan = scan_input(fixed_data, input_type)
    if isinstance(re_scan, tuple) and len(re_scan) == 4:
        re_threats, _, _, _ = re_scan
    elif isinstance(re_scan, tuple) and len(re_scan) == 3:
        re_threats, _, _ = re_scan
    else:
        re_threats = re_scan if isinstance(re_scan, list) else [re_scan]
    
    milliseconds = int((time.time() - start_time) * 1000)
    
    # Successfully remediated
    if not re_threats:
        status = "RESOLVED"
        action_applied = "Threat quarantined and verified"
        
        log_event("SOLVED", threats, risk_score, fixed_time=True, solution="Threat remediated", status=status,
                 threat_type=threat_type, ip_address=ip_address, user_agent=user_agent,
                 request_method=request_method, endpoint=endpoint, action_applied=action_applied,
                 raw_payload=str(input_data)[:200], sanitized_payload=str(fixed_data)[:200],
                 detection_rule=detection_rule, milliseconds_to_fix=milliseconds)
        return "SAFE", "Threat remediated & verified!", fixed_data
    else:
        # Fix failed - requires manual review
        status = "DETECTED"
        action_applied = "Quarantined - Manual review required"
        log_event("PENDING", threats, risk_score, solution="Pending review", status=status, threat_type=threat_type,
                 ip_address=ip_address, user_agent=user_agent, request_method=request_method,
                 endpoint=endpoint, action_applied=action_applied,
                 raw_payload=str(input_data)[:200], sanitized_payload=str(fixed_data)[:200],
                 detection_rule=detection_rule, milliseconds_to_fix=milliseconds)
        return "PENDING", "Threat detected - Manual review required", fixed_data
