
<div align="center">

# 🌐 NetProbe

🌐 [English](README.md) | [Türkçe](README.tr.md)

### Reliable File Transfer over UDP

**Computer Networks · Socket Programming · Network Performance Analysis**

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![UDP](https://img.shields.io/badge/UDP-0B4F82?style=for-the-badge)
![ARQ](https://img.shields.io/badge/Stop--and--Wait_ARQ-087E8B?style=for-the-badge)
![SHA256](https://img.shields.io/badge/SHA--256-2563EB?style=for-the-badge)

**An experimental file-transfer system that implements reliability mechanisms over UDP and analyzes network performance under different conditions.**

🌐 **Documentation:** [English](README.md) | [Türkçe](README.tr.md)

</div>

---

## 🔍 Project Overview

UDP is a connectionless transport protocol that does not guarantee packet delivery, ordering, or retransmission.

**NetProbe** explores how reliable file transfer can be implemented at the application layer using Python socket programming.

The project implements:

- Packet sequence numbers and acknowledgments (ACKs)
- Stop-and-Wait Automatic Repeat reQuest (ARQ)
- Timeout handling and packet retransmission
- Duplicate-packet detection
- SHA-256 file-integrity verification
- Network event logging
- Performance analysis and experimental scenarios

The main objective is to understand how reliability mechanisms affect transfer behavior and performance.

---

## ⚙️ System Architecture

The application uses a client-server architecture.

```text
       CLIENT                         SERVER
         |                              |
         |------- START packet -------->|
         |<---------- ACK --------------|
         |                              |
         |-------- DATA #1 ------------>|
         |<---------- ACK --------------|
         |                              |
         |-------- DATA #2 ------------>|
         |                              |
         |       [ACK timeout]          |
         |                              |
         |------ Retransmit #2 -------->|
         |<---------- ACK --------------|
         |                              |
         |----------- FIN ------------->|
         |<--------- FIN_ACK -----------|
         |                              |
         |      SHA-256 verified        |
```

The client waits for an acknowledgment before sending the next data packet.

If an acknowledgment is not received within the configured timeout, the packet is retransmitted, subject to the maximum retry limit.

---

## 🚀 Key Features

### 1. Reliable UDP File Transfer

Implements Stop-and-Wait ARQ using sequence numbers, acknowledgments, timeouts, and retransmissions.

### 2. File Integrity Verification

Uses SHA-256 hashing to verify whether the reconstructed file matches the original file.

### 3. Duplicate Packet Handling

Prevents duplicate DATA packets from being written to the reconstructed file more than once.

### 4. Network Event Logging

Records transfer events in CSV/JSON logs for subsequent analysis.

### 5. Network Performance Evaluation

Supports measurement of:

- Throughput
- Goodput
- Average round-trip time (RTT)
- Packet loss rate
- Retransmission count and rate
- Transfer completion time
- File-integrity status

### 6. Experimental Scenarios

Includes experiments varying:

- File size
- Packet size
- Timeout duration
- Simulated packet loss

The repository also includes TCP client/server implementations for comparison.

---

## 🛠️ Technologies

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| UDP Sockets | Packet-based file transfer |
| Stop-and-Wait ARQ | Reliable packet delivery |
| SHA-256 | File-integrity verification |
| Pandas | Performance data analysis |
| Matplotlib | Experimental visualizations |
| Unittest | Automated testing |

---

## 📁 Project Structure

```text
netprobe/
├── client.py
├── server.py
├── protocol.py
├── config.py
├── logger.py
├── analyzer.py
├── experiments.py
├── tcp_client.py
├── tcp_server.py
├── tests/
├── test_files/
├── received_files/
├── logs/
├── results/
├── requirements.txt
└── README.md
```

**Main components:**

- `client.py` — UDP file-transfer client
- `server.py` — UDP receiver and file reconstruction
- `protocol.py` — Packet structure and integrity utilities
- `analyzer.py` — Performance metric calculations
- `experiments.py` — Automated experimental scenarios
- `logger.py` — Event logging
- `tests/` — Unit tests

---

## 💻 Installation

Clone the repository:

```bash
git clone https://github.com/Rima2002/netprobe.git
cd netprobe
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

File transfer uses Python's socket programming facilities. External dependencies are used for analysis and visualization.

---

## ▶️ Running NetProbe

### Step 1: Start the Server

Open a terminal and run:

```bash
python server.py --host 127.0.0.1 --port 5005 --once
```

### Step 2: Start the Client

Open another terminal:

```bash
python client.py --server-ip 127.0.0.1 --server-port 5005 --file test_files/medium.bin
```

### Step 3: Simulate Packet Loss

Run the server with simulated ACK loss:

```bash
python server.py --host 127.0.0.1 --port 5005 --once --ack-loss-rate 0.2
```

Then run the client with configurable transfer parameters:

```bash
python client.py --server-ip 127.0.0.1 --server-port 5005 --file test_files/medium.bin --packet-size 1024 --timeout 1.0 --loss-rate 0.1 --max-retries 5
```

These settings allow the reliability mechanisms to be examined under artificial packet-loss conditions.

---

## 📊 Performance Analysis

Run the analyzer on a sample client log:

```bash
python analyzer.py --log logs/sample_client_log.csv
```

The analyzer generates CSV and JSON summaries of transfer performance.

To run the experimental scenarios:

```bash
python experiments.py
```

The experimental workflow is designed to produce performance data and plots examining the effects of file size, packet size, timeout, and simulated packet loss.

**Note:** Generated plots are not currently committed to the repository. Run the experiments locally to create them.

---

## 🧪 Automated Tests

Run the unit tests:

```bash
python -m unittest discover tests
```

The tests cover aspects of:

- Packet construction and parsing
- Checksum verification
- SHA-256 hashing
- Duplicate-packet handling
- Performance metric calculations

---

## 🔬 Technical Insights

NetProbe illustrates several networking trade-offs:

**Reliability vs. Performance**

Acknowledgments and retransmissions improve delivery reliability but introduce additional communication overhead and waiting time.

**Timeout Configuration**

Short timeouts can cause unnecessary retransmissions, while long timeouts can delay recovery from packet loss.

**Packet Size**

Packet size affects the number of transmissions and the overhead associated with acknowledgments.

**Integrity Verification**

SHA-256 provides an end-to-end check of the reconstructed file's contents.

These relationships can be investigated through the included experimental scenarios.

---

## 🔭 Future Improvements

Potential extensions include:

- Implementing sliding-window protocols
- Comparing Stop-and-Wait with Go-Back-N and Selective Repeat
- Extending performance evaluation to real network conditions
- Adding additional automated tests
- Developing a graphical monitoring interface

---

<div align="center">

### 👩‍💻 Developed by Rima Farah Eleuch

Computer Engineering Student  
Bursa Technical University, Türkiye

[![GitHub](https://img.shields.io/badge/GitHub-Rima2002-0B4F82?style=for-the-badge&logo=github)](https://github.com/Rima2002)

</div>
