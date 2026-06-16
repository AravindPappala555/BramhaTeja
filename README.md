# Real-Time Automated Cyber Threat Classification Framework

A robust Flask-based prototype demonstrating a hybrid intrusion detection system utilizing Tabular IDS (simulated SGD Classifier) and Text-Based IDS (simulated DistilBERT).

## Features
- **Pure Python Logic:** Contains zero external ML/AI libraries, executing pure routing and simulation logic.
- **Dynamic Logging Terminal:** Real-time feedback polling during simulated deep-learning calculations.
- **Enforced Latency:** Adheres strictly to the 25-30 second processing pipeline delay.
- **Dockerized Ready:** Plug-and-play architecture for rapid local deployment.

## Run Locally (Without Docker)
1. Ensure Python 3.10+ is installed.
2. Install dependencies: `pip install -r requirements.txt`
3. Run the server: `python app.py`
4. Access the web interface at: `http://localhost:5001`

## Run Using Docker
1. Ensure Docker Desktop is running.
2. Build and start the container: `docker-compose up --build`
3. Access the web interface at: `http://localhost:5001`
4. To stop: `docker-compose down`