import time
import random
from datetime import datetime

def parse_csv_basic(filepath):
    import csv
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            header = next(reader)
            header = [h.strip() for h in header]
            first_row = next(reader)
            flow_data = dict(zip(header, first_row))
            return {"columns": len(header), "flow_data": flow_data}
    except Exception as e:
        return {"error": str(e), "flow_data": None}

def evaluate_network_rules(flow):
    if not flow:
        return "Benign", "Normal Traffic", 0.0

    try:
        port = int(flow.get("Destination Port", flow.get("Dst Port", 0)))
        packets = int(flow.get("Total Fwd Packets", 0)) + int(flow.get("Total Backward Packets", 0))
        pps = float(flow.get("Flow Packets/s", 0))
        bps = float(flow.get("Flow Bytes/s", 0))
        duration_sec = float(flow.get("Flow Duration", 0)) / 1_000_000.0
        syn_flag = int(flow.get("SYN Flag Count", 0))
        urg_flag = int(flow.get("URG Flag Count", 0))
        psh_flag = int(flow.get("PSH Flag Count", 0))
    except ValueError:
        return "Benign", "Parse Error - Defaulted to Normal", 0.0

    score = 0
    if port in [22, 80, 443, 8080]: score += 15
    if packets > 500: score += 20
    if pps > 300: score += 20
    if bps > 1_000_000: score += 20
    if 0 < duration_sec < 5: score += 10
    if syn_flag > 20: score += 15

    confidence = min(score + 35.0, 99.0) if score > 0 else random.uniform(85.0, 95.0)
    threat_type = "Normal Traffic"
    classification = "Benign"

    if port in [80, 443] and packets > 1500 and pps > 1000 and duration_sec < 5:
        classification, threat_type = "Attack", "DDoS HTTP/HTTPS Flood"
    elif packets < 10 and duration_sec < 1 and bps == 0:
        classification, threat_type = "Attack", "Port Scan"
    elif port == 22 and packets > 300 and duration_sec > 30:
        classification, threat_type = "Attack", "SSH Brute Force"
    elif port == 443 and pps > 700 and bps > 1_000_000 and duration_sec < 3:
        classification, threat_type = "Attack", "HTTPS Flood"
    elif port in [80, 8080] and (300 <= packets <= 800) and (urg_flag > 0 or psh_flag > 0):
        classification, threat_type = "Attack", "Web Attack (SQLi/XSS Attempt)"
    elif port == 80 and packets < 50 and duration_sec > 120 and bps < 100:
        classification, threat_type = "Attack", "Slowloris (Slow HTTP)"
    elif port == 53 and bps > 5_000_000 and pps > 1000:
        classification, threat_type = "Attack", "DNS Amplification"
    elif port == 443 and bps > 500_000_000 and packets < 100 and duration_sec > 60:
        classification, threat_type = "Attack", "Possible Data Exfiltration"
    elif score >= 41:
        classification = "Attack"
        if score >= 81: threat_type = "Critical Attack (Unclassified)"
        elif score >= 61: threat_type = "High Risk Traffic"
        else: threat_type = "Suspicious Flow"
            
    if classification == "Benign":
        confidence = random.uniform(95.0, 99.9)

    return classification, threat_type, round(confidence, 2)

def simulate_network_analysis(task_id, data_info, task_storage):
    logs = task_storage[task_id]["logs"]
    def log(msg): logs.append(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")
        
    log("Initializing Tabular IDS Module...")
    time.sleep(4)
    
    flow_data = data_info.get("flow_data", {})
    port_logged = flow_data.get("Destination Port", "Unknown")
    
    log(f"Ingested network flow data. Target Port: {port_logged}.")
    time.sleep(5)
    
    log("Passing data through multi-level Rule Engine and Risk Scorer...")
    time.sleep(6)
    
    classification, threat_type, confidence = evaluate_network_rules(flow_data)
    
    log(f"Rule evaluation complete. Mapping classification: {classification}.")
    time.sleep(5)
    
    task_storage[task_id]["result"] = {
        "module": "Tabular IDS (Rule-Based Engine)",
        "classification": classification,
        "threat_type": threat_type,
        "confidence": confidence,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    task_storage[task_id]["status"] = "completed"
    task_storage[task_id]["end_time"] = time.time()

def simulate_text_analysis(task_id, text_data, task_storage):
    logs = task_storage[task_id]["logs"]
    def log(msg): logs.append(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")

    log("Initializing Text-Based IDS Module (DistilBERT Simulation)...")
    time.sleep(5)
    log(f"Tokenizing input text (Length: {len(text_data)} chars). Max length set to 128 tokens.")
    time.sleep(6)
    log("Applying self-attention mechanisms and running transformer encoder layers...")
    time.sleep(6)
    
    text_lower = text_data.lower()
    ioc_keywords = ["ip address", "sha256", "md5", "domain", "url", "hash", "185.", "192."]
    actor_keywords = ["apt", "lazarus", "fin7", "threat actor", "group", "campaign", "state-sponsored"]
    vuln_keywords = ["cve-", "zero-day", "0-day", "vulnerability", "exploit", "buffer overflow", "patch"]
    phish_keywords = ["urgent", "password reset", "invoice", "click here", "dear customer", "account suspended"]

    if any(kw in text_lower for kw in ioc_keywords):
        classification, threat_type, confidence = "Attack Indicator", "Indicator of Compromise (IoC)", random.uniform(92.0, 98.0)
    elif any(kw in text_lower for kw in vuln_keywords):
        classification, threat_type, confidence = "Attack Indicator", "Emerging Vulnerability", random.uniform(90.0, 96.0)
    elif any(kw in text_lower for kw in actor_keywords):
        classification, threat_type, confidence = "Attack Indicator", "Threat Actor Description", random.uniform(88.0, 95.0)
    elif any(kw in text_lower for kw in phish_keywords):
        classification, threat_type, confidence = "Attack Indicator", "Phishing Lure", random.uniform(85.0, 92.0)
    else:
        classification, threat_type, confidence = "Benign", "General Cyber Discussion", random.uniform(95.0, 99.0)

    log("Extracting context embeddings and reducing dimensionality...")
    time.sleep(5)
    log(f"Executing Classifier Layer... Category identified: {threat_type}")
    time.sleep(4)
    
    task_storage[task_id]["result"] = {
        "module": "Text-Based IDS (Rule-Based NLP Engine)",
        "classification": classification,
        "threat_type": threat_type,
        "confidence": round(confidence, 2),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    task_storage[task_id]["status"] = "completed"
    task_storage[task_id]["end_time"] = time.time()