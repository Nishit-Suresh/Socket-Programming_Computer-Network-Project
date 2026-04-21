import socket, ssl, os, hashlib, struct, time, threading, json, logging

logging.basicConfig(level=logging.INFO, format="[SERVER %(asctime)s] %(message)s", datefmt="%H:%M:%S")
log = logging.getLogger("server")

HOST, PORT, CHUNK_SIZE, TIMEOUT, WINDOW_SIZE = "0.0.0.0", 5000, 8192, 10.0, 32
SERVER_CERT, SERVER_KEY = "certs/server.crt", "certs/server.key"

PKT_LIST_REQ, PKT_LIST_RESP = b'\x01', b'\x02'
PKT_DL_REQ, PKT_META, PKT_DATA = b'\x03', b'\x04', b'\x05'
PKT_ACK, PKT_DONE, PKT_ERROR = b'\x06', b'\x08', b'\xFF'

def md5(data): return hashlib.md5(data).hexdigest()
def md5_file(path):
    h = hashlib.md5()
    with open(path,"rb") as f:
        for b in iter(lambda: f.read(65536), b""): h.update(b)
    return h.hexdigest()

def send_pkt(sock, t, payload):
    sock.sendall(t + struct.pack("!I", len(payload)) + payload)

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c: raise ConnectionError("Disconnected")
        buf.extend(c)
    return bytes(buf)

def recv_pkt(sock):
    h = recv_exact(sock, 5)
    return h[0:1], recv_exact(sock, struct.unpack("!I", h[1:5])[0])

def build_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(SERVER_CERT, SERVER_KEY)
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

class Session:
    def __init__(self, conn, addr, serve_dir):
        self.conn, self.addr, self.dir = conn, addr, serve_dir

    def run(self):
        log.info(f"[{self.addr}] Connected")
        self.conn.settimeout(TIMEOUT)
        try:
            while True:
                try: t, payload = recv_pkt(self.conn)
                except (ConnectionError, socket.timeout): break
                if t == PKT_LIST_REQ: self._list()
                elif t == PKT_DL_REQ: self._download(payload)
                elif t == PKT_DONE: break
        finally:
            try: self.conn.shutdown(socket.SHUT_RDWR)
            except: pass
            self.conn.close()

    def _list(self):
        files = [{"name": f, "size": os.path.getsize(os.path.join(self.dir, f))}
                 for f in os.listdir(self.dir) if os.path.isfile(os.path.join(self.dir, f))]
        send_pkt(self.conn, PKT_LIST_RESP, json.dumps(files).encode())

    def _download(self, payload):
        info = json.loads(payload)
        path = os.path.realpath(os.path.join(self.dir, info["filename"]))
        if not path.startswith(self.dir) or not os.path.isfile(path):
            send_pkt(self.conn, PKT_ERROR, b"File not found"); return
        total = (os.path.getsize(path) + CHUNK_SIZE - 1) // CHUNK_SIZE
        have  = set(info.get("have_chunks", []))
        send_pkt(self.conn, PKT_META, json.dumps({
            "file_size": os.path.getsize(path), "total_chunks": total, "file_md5": md5_file(path)
        }).encode())
        needed, unacked, acked = [i for i in range(total) if i not in have], {}, set()
        t0, sent = time.monotonic(), 0
        with open(path,"rb") as f:
            def send_chunk(idx):
                f.seek(idx * CHUNK_SIZE); data = f.read(CHUNK_SIZE)
                send_pkt(self.conn, PKT_DATA, struct.pack("!II",idx,total) + md5(data).encode() + data)
                unacked[idx] = time.monotonic(); nonlocal sent; sent += len(data)
            while len(acked) < total:
                while needed and len(unacked) < WINDOW_SIZE: send_chunk(needed.pop(0))
                try:
                    pt, pl = recv_pkt(self.conn)
                    if pt == PKT_ACK:
                        for idx in json.loads(pl)["acked"]: acked.add(idx); unacked.pop(idx, None)
                        print(f"[Acknowldge Recieved from Client] ID: {idx}")
                    elif pt == PKT_DONE: break
                except socket.timeout:
                    now = time.monotonic()
                    for idx in [i for i,(t) in unacked.items() if now-t > TIMEOUT]: send_chunk(idx)
        log.info(f"[{self.addr}] Done — {sent/1024:.1f} KB in {time.monotonic()-t0:.2f}s")

class Server:
    def __init__(self, serve_dir="."):
        self.dir = os.path.abspath(serve_dir)
        self.ctx = build_ctx()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((HOST, PORT)); self.sock.listen(16)
        log.info(f"Listening on {HOST}:{PORT} | Serving: {self.dir}")

    def run(self):
        while True:
            try: conn, addr = self.sock.accept()
            except KeyboardInterrupt: break
            try: tls = self.ctx.wrap_socket(conn, server_side=True)
            except ssl.SSLError as e: log.warning(f"TLS failed: {e}"); conn.close(); continue
            threading.Thread(target=Session(tls, addr, self.dir).run, daemon=True).start()

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--dir", default=".");p.add_argument("--window", default=32); args = p.parse_args()
    WINDOW_SIZE = int(args.window)
    Server(args.dir).run()