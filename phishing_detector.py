import email
from email.policy import default
import ipaddress
import socket

def analyze_email_headers(raw_email_data):
    """
    Parses email headers and assigns a suspiciousness score.
    A higher score indicates a higher likelihood of phishing.
    """
    # Parse the email headers
    # We use policy=default to handle parsing the headers
    try:
        msg = email.message_from_string(raw_email_data, policy=default)
    except Exception as e:
        return {"error": "Failed to parse email data", "details": str(e)}

    # Initialize a suspiciousness score
    score = 0
    analysis = {}

    # --- 1. Check for Sender Authentication (SPF, DKIM, DMARC) ---
    auth_results = msg.get('Authentication-Results', '')
    if not auth_results:
        score += 3  # Major red flag
        analysis['Authentication'] = "❌ Missing Authentication-Results header (SPF/DKIM/DMARC status unknown)."
    else:
        # Simple check for 'fail' or 'softfail'
        auth_status = "Pass"
        if "spf=fail" in auth_results or "dkim=fail" in auth_results:
            score += 5 # Critical red flag
            auth_status = "Critical Failure"
        elif "spf=softfail" in auth_results or "dkim=temperror" in auth_results:
            score += 2 # Minor red flag
            auth_status = "Soft Fail/Error"

        analysis['Authentication'] = f"✅ Authentication Results: {auth_status}. ({auth_results})"

    # --- 2. Check Number of Hops (Received Headers) ---
    received_headers = msg.get_all('Received', [])
    num_hops = len(received_headers)
    analysis['Hops'] = f"📬 Number of Hops: {num_hops}. (High hop count may be suspicious)"
    if num_hops > 10: # Arbitrarily high number for suspiciousness
        score += 1

    # --- 3. Check for Common Suspicious/Spam Headers ---
    # Non-standard headers often indicate a spammer trying to bypass filters
    suspicious_headers = ['X-Mailer', 'X-Priority', 'X-Originating-IP', 'Return-Path']
    found_suspicious_headers = [h for h in suspicious_headers if h in msg]
    if found_suspicious_headers:
        score += len(found_suspicious_headers)
        analysis['Suspicious_Headers'] = f"⚠️ Found suspicious headers: {', '.join(found_suspicious_headers)}"

    # --- 4. Basic Header Anomalies (Date/Subject Mismatch) ---
    if not msg.get('Date') or not msg.get('Subject'):
        score += 2
        analysis['Anomalies'] = "⚠️ Missing required Date or Subject headers."
    
    # --- 5. IP/Domain Check (Most Recent Sender IP) ---
    # The last 'Received' header contains the IP of the sending MTA
    sender_ip = None
    if received_headers:
        # This is a simplification; a full parse would extract the first
        # IP in the first 'Received' header chain (most recent hop)
        # We will try a simple extraction for the last hop (actual sender or first public relay)
        last_received = received_headers[0] 
        parts = last_received.split()
        for i, part in enumerate(parts):
            if part == 'from' and i + 1 < len(parts):
                # Try to extract an IP from the 'by' clause or parentheses
                try:
                    # Look for IP in the last parentheses or square brackets
                    ip_start = last_received.rfind('[')
                    ip_end = last_received.rfind(']')
                    if ip_start != -1 and ip_end != -1:
                        ip_candidate = last_received[ip_start+1:ip_end]
                        ipaddress.ip_address(ip_candidate)
                        sender_ip = ip_candidate
                        break
                except ValueError:
                    pass # Not a valid IP

    if sender_ip:
        analysis['Sender_IP'] = f"📍 Extracted Sender IP: {sender_ip}"
        
        # Reverse DNS lookup check (very noisy, but good as a check)
        try:
            domain_from_ip = socket.gethostbyaddr(sender_ip)[0]
            analysis['Reverse_DNS'] = f"🌐 Reverse DNS: {domain_from_ip}"
        except socket.herror:
             analysis['Reverse_DNS'] = "🚫 No Reverse DNS entry found for IP."
             score += 1
    else:
        analysis['Sender_IP'] = "🚫 Could not reliably extract sender IP."
        score += 1


    # --- Final Result ---
    return {
        "suspiciousness_score": score,
        "is_phishing_risk": score >= 5, # Threshold
        "details": analysis
    }

# --- Example Usage ---
# A malicious email with a failed SPF check and non-standard headers.
# Note: The raw email string must contain all the headers exactly as delivered.
raw_phishing_email = """
Received: from unknown (HELO mail.bad-server.xyz) ([1.2.3.4])
    by good-relay.com with SMTP id 12345 (version=TLS1_2)
    for <user@example.com>; Thu, 21 Oct 2025 15:00:00 +0530
Authentication-Results: good-relay.com; spf=fail (sender IP is 1.2.3.4)
    smtp.mailfrom=malicious@sender.com; dkim=none
From: "Customer Service" <support@malicious-domain.net>
To: recipient@example.com
Subject: Your account requires immediate verification
Date: Thu, 21 Oct 2025 10:30:00 -0400
Message-ID: <abc123def456@malicious-domain.net>
X-Priority: 1 (Highest)
X-Mailer: Custom PhishMailer v3.0

Dear user, click the link below to verify your account.
...
"""

# A clean email example
raw_clean_email = """
Received: from mail-tester.com (HELO mail-tester.com) ([20.0.0.1])
    by vercel-relay.com with ESMTP id 67890
    for <test@example.com>; Thu, 21 Oct 2025 15:00:00 +0530
Authentication-Results: vercel-relay.com; spf=pass (sender IP is 20.0.0.1)
    smtp.mailfrom=clean@sender.com; dkim=pass header.i=@sender.com
From: "Clean Sender" <clean@sender.com>
To: recipient@example.com
Subject: Your weekly update
Date: Thu, 21 Oct 2025 10:30:00 -0400
Message-ID: <ghi789jkl012@sender.com>

This is a clean email body.
...
"""

# print("--- Phishing Email Analysis ---")
# print(analyze_email_headers(raw_phishing_email))

# print("\n--- Clean Email Analysis ---")
# print(analyze_email_headers(raw_clean_email))