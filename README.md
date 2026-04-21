# Reliable File Transfer Protocol (Custom FTP)

A chunk-based, resumable file transfer system built over **TCP + SSL/TLS** in pure Python.

---

## Features

- **Chunk-based transfer** — files are split into 8KB chunks and transferred sequentially
- **Resume interrupted transfers** — partially downloaded files are saved as `.part` files and resumed on reconnection
- **Integrity checking** — MD5 checksum verified per chunk and again on the whole file after assembly
- **Throughput optimization** — sliding window of 32 unacknowledged chunks on the server side; batched ACKs every 16 chunks on the client side
- **SSL/TLS encryption** — all data encrypted in transit using Python's built-in `ssl` module
- **Multi-client support** — server spawns a new thread per connection, allowing multiple simultaneous downloads
- **Pure Python** — only standard library + `cryptography` package required

---

## Project Structure

```
CN_MINIPROJECT/
├── certs/
│   ├── ca.crt          # Certificate Authority certificate
│   ├── ca.key          # CA private key
│   ├── server.crt      # Server certificate
│   ├── server.key      # Server private key
│   ├── client.crt      # Client certificate (mutual TLS)
│   └── client.key      # Client private key
├── files/              # Folder containing files to serve
├── server.py           # Server code
├── client.py           # Client code
└── generate_certs.py   # Certificate generation script
```

---

## Requirements

- Python 3.10+
- `cryptography` package

Install dependency:
```bash
pip install cryptography
```

---

## Setup

### Step 1 — Generate certificates (one time only)
```bash
python generate_certs.py
```
This creates the `certs/` folder with all required certificates.

### Step 2 — Add files to serve
Create a `files/` folder and place any files you want to transfer inside it:
```bash
mkdir files
```

---

## Running (Same Laptop)

**Terminal 1 — start the server:**
```bash
python server.py --dir ./files
```

**Terminal 2 — list files and download:**
```bash
python client.py list
python client.py download text.docx
```

---

## Running (Two Laptops on Same WiFi)

### On the server laptop:

1. Find the server's IP address:
```bash
ipconfig
```
Note the **IPv4 Address** (e.g. `192.168.1.5`)

2. Update `generate_certs.py` — replace `127.0.0.1` with the server's IP:
```python
x509.IPAddress(ipaddress.IPv4Address("192.168.1.5")),
```

3. Regenerate certificates:
```bash
python generate_certs.py
```

4. Allow port through firewall (run PowerShell as Administrator):
```powershell
netsh advfirewall firewall add rule name="RFTP" protocol=TCP dir=in localport=5000 action=allow
```

5. Start the server:
```bash
python server.py --dir ./files
```

### On the client laptop:

1. Copy the entire `certs/` folder from the server laptop to the client laptop

2. Run the client with the server's IP:
```bash
python client.py --host 192.168.1.5 list
python client.py --host 192.168.1.5 download text.docx
```

---

## Protocol Overview

| Packet | Value | Description |
|--------|-------|-------------|
| `PKT_LIST_REQ` | `\x01` | Client requests file list |
| `PKT_LIST_RESP` | `\x02` | Server sends file list |
| `PKT_DL_REQ` | `\x03` | Client requests file download |
| `PKT_META` | `\x04` | Server sends file metadata |
| `PKT_DATA` | `\x05` | Server sends a data chunk |
| `PKT_ACK` | `\x06` | Client acknowledges chunks |
| `PKT_DONE` | `\x08` | Transfer complete |
| `PKT_ERROR` | `\xFF` | Error message |

### Packet Frame Format
```
[type 1B][payload_length 4B][payload]
```

### Data Chunk Format
```
[chunk_index 4B][total_chunks 4B][md5_hash 32B][data]
```

---

## How Resume Works

1. During download, received chunks are saved to a `.part` file every few seconds
2. If the transfer is interrupted, the `.part` file remains on disk
3. On the next download attempt, the client reads the `.part` file and sends the list of already-received chunks to the server
4. The server skips those chunks and only sends the missing ones
5. After all chunks are received, the `.part` file is deleted

---

## Security

- All communication is encrypted using **TLS** (Transport Layer Security)
- Server identity is verified using certificates signed by a local Certificate Authority
- Self-signed certificates are generated locally using the `cryptography` package — no third-party CA required
- Per-chunk and whole-file **MD5 integrity checks** ensure data is not corrupted in transit

---

## CLI Reference

### Server
```bash
python server.py --dir ./files
```
| Argument | Default | Description |
|----------|---------|-------------|
| `--dir` | `.` | Directory to serve files from |

### Client
```bash
python client.py [--host HOST] [--port PORT] [--dir DIR] {list,download}
```
| Argument | Default | Description |
|----------|---------|-------------|
| `--host` | `127.0.0.1` | Server IP address |
| `--port` | `5000` | Server port |
| `--dir` | `.` | Directory to save downloaded files |
| `list` | — | List available files on server |
| `download <filename>` | — | Download a specific file |
