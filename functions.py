import time
import random
from datetime import datetime

def parse_csv_basic(filepath):
    """Basic pure-python CSV parsing to satisfy file upload requirement without Pandas."""
    import csv
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            header = next(reader)
            first_row = next(reader)
            return {"columns": len(header), "sample_data": first_row[:5]}
    except Exception as e:
        return {"error": str(e)}

def simulate_network_analysis(task_id, data_info, task_storage):
    """Simulates the Tabular IDS Module (SGD Classifier) over ~27 seconds."""
    logs = task_storage[task_id]["logs"]
    
    def log(msg):
        ts = datetime.now().strftime("%H:%M:%S")
        logs.append(f"[{ts}] {msg}")
        
    log("Initializing Tabular IDS Module (SGD Classifier)...")
    time.sleep(5)
    
    log(f"Loading incoming network flow data. Extracted {data_info.get('columns', 77)} numeric features.")
    time.sleep(6)
    
    log("Preprocessing data: Downcasting float64 to float32 and applying StandardScaler...")
    time.sleep(5)
    
    log("Executing partial_fit() for streaming anomaly detection...")
    time.sleep(7)
    
    log("Comparing feature vectors against known signatures (DDoS, PortScan, Botnet)...")
    time.sleep(4)
    
    # Generate Output
    is_attack = random.choice([True, False])
    classification = "Attack" if is_attack else "Benign"
    threat_type = random.choice(["DDoS", "PortScan", "Botnet", "Infiltration"]) if is_attack else "Normal Traffic"
    
    log("Finalizing Tabular Predictions...")
    
    task_storage[task_id]["result"] = {
        "module": "Tabular IDS (Network Traffic)",
        "classification": classification,
        "threat_type": threat_type,
        "confidence": round(random.uniform(85.0, 99.0), 2),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    task_storage[task_id]["status"] = "completed"
    task_storage[task_id]["end_time"] = time.time()

def simulate_text_analysis(task_id, text_data, task_storage):
    """Simulates the Text-Based IDS Module (DistilBERT) over ~28 seconds."""
    logs = task_storage[task_id]["logs"]
    
    def log(msg):
        ts = datetime.now().strftime("%H:%M:%S")
        logs.append(f"[{ts}] {msg}")

    log("Initializing Text-Based IDS Module (DistilBERT)...")
    time.sleep(5)
    
    log(f"Tokenizing input text (Length: {len(text_data)} chars). Max length set to 128 tokens.")
    time.sleep(6)
    
    log("Applying self-attention mechanisms and running transformer encoder layers...")
    time.sleep(7)
    
    log("Extracting context embeddings and reducing dimensionality...")
    time.sleep(5)
    
    log("Executing Softmax/Classifier Layer for Multi-Class Threat Identification...")
    time.sleep(5)
    
    # Generate Output
    categories = ["Indicator of Compromise (IoC)", "Threat Actor Description", "Emerging Vulnerability", "Phishing Lure"]
    
    log("Finalizing Threat Text Analysis...")
    
    task_storage[task_id]["result"] = {
        "module": "Text-Based IDS (Cyber Threat Intelligence)",
        "classification": random.choice(categories),
        "threat_type": "Emerging Textual Threat",
        "confidence": round(random.uniform(90.0, 95.0), 2),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    task_storage[task_id]["status"] = "completed"
    task_storage[task_id]["end_time"] = time.time()