import os
import uuid
import threading
import time
from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, session
from werkzeug.utils import secure_filename
from config import Config
from functions import simulate_network_analysis, simulate_text_analysis, parse_csv_basic

app = Flask(__name__)
app.config.from_object(Config)

# In-memory storage for active tasks (Suitable for prototype)
tasks = {}

# --- LOGIN & LOGOUT ROUTES ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    # If already logged in, redirect to dashboard
    if session.get('logged_in'):
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        # Prototype dummy authentication
        if username == 'admin' and password == 'admin':
            session['logged_in'] = True  # Securely remember the user
            return redirect(url_for('index'))
        else:
            return render_template('login.html', error="Invalid credentials. Intrusion attempt logged.")
            
    return render_template('login.html')

@app.route('/logout')
def logout():
    # Remove the user from the session
    session.pop('logged_in', None)
    return redirect(url_for('login'))

# --- PROTECTED DASHBOARD ROUTE ---
@app.route('/')
def index():
    # SECURITY CHECK: Redirect to login if not authenticated
    if not session.get('logged_in'):
        return redirect(url_for('login'))
        
    return render_template('index.html')

# --- PROTECTED PROCESSING ROUTES ---
@app.route('/process', methods=['POST'])
def process():
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    task_id = str(uuid.uuid4())
    tasks[task_id] = {
        "status": "processing",
        "logs": [],
        "result": None,
        "start_time": time.time(),
        "end_time": None
    }
    
    analysis_type = request.form.get('analysis_type')
    
    if analysis_type == 'network':
        file = request.files.get('network_file')
        data_info = {}
        if file and file.filename != '':
            filename = secure_filename(file.filename)
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(filepath)
            data_info = parse_csv_basic(filepath)
            os.remove(filepath) 
            
        thread = threading.Thread(target=simulate_network_analysis, args=(task_id, data_info, tasks))
        thread.start()
        
    elif analysis_type == 'text':
        text_data = request.form.get('threat_text', '')
        thread = threading.Thread(target=simulate_text_analysis, args=(task_id, text_data, tasks))
        thread.start()
        
    return redirect(url_for('processing', task_id=task_id))

@app.route('/processing/<task_id>')
def processing(task_id):
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    if task_id not in tasks:
        return "Task not found", 404
    return render_template('processing.html', task_id=task_id)

@app.route('/api/status/<task_id>')
def task_status(task_id):
    # API endpoints usually return 401 Unauthorized instead of redirecting
    if not session.get('logged_in'):
        return jsonify({"status": "error", "message": "Unauthorized"}), 401

    task = tasks.get(task_id)
    if not task:
        return jsonify({"status": "error", "message": "Task not found"}), 404
    return jsonify({
        "status": task["status"],
        "logs": task["logs"],
        "result": task["result"]
    })

@app.route('/results/<task_id>')
def results(task_id):
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    task = tasks.get(task_id)
    if not task or task["status"] != "completed":
        return redirect(url_for('index'))
        
    processing_time = round(task["end_time"] - task["start_time"], 2)
    return render_template('results.html', result=task["result"], time=processing_time)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=True)