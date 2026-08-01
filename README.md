# Noise Monitor
**Author:** TrinTech Digital Defense  
**Purpose:** Background network traffic analysis, packet sniffing, and rogue broadcast detection.

## Architecture
Optimized for Termux/Ubuntu PRoot mobile SOC environments. Captures and analyzes network noise without heavy memory overhead.

## Directory Structure
- `noise_monitor.py` : Core capture engine
- `run_monitor.sh`   : Executable bash wrapper
- `requirements.txt` : Python dependencies (e.g., Scapy)
- `/logs/`           : Storage for PCAP files and textual traffic logs

## Usage
`./run_monitor.sh [interface]`
