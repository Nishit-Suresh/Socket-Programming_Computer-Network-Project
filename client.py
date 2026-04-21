import socket, ssl, os, hashlib, struct, time, json, logging

logging.basicConfig(level=logging.INFO, format="[CLIENT %(asctime)s] %(message)s", datefmt="%H:%M:%S")  #format for logging in 
log = logging.getLogger("client")

SERVER_HOST, SERVER_PORT, CHUNK_SIZE, TIMEOUT, ACK_BATCH = "127.0.0.1", 5000, 8192, 10.0, 16            #program constants
CA_CERT, PARTIAL_EXT = "certs/ca.crt", ".part"                                                          #".part" is added to handle incomplete downloads and resumes

PKT_LIST_REQ, PKT_LIST_RESP = b'\x01', b'\x02'
PKT_DL_REQ, PKT_META, PKT_DATA = b'\x03', b'\x04', b'\x05'
PKT_ACK, PKT_DONE, PKT_ERROR = b'\x06', b'\x08', b'\xFF'

def md5(data): return hashlib.md5(data).hexdigest()                                        #returns the MD5 data's hash in the form of a string
def md5_file(path):                                                                        #read the file 64KB at once to prevent it from loading entire file at a time
    h = hashlib.md5()
    with open(path,"rb") as f:
        for b in iter(lambda: f.read(65536), b""): h.update(b)
    return h.hexdigest()

def send_pkt(sock, t, payload):
    sock.sendall(t + struct.pack("!I", len(payload)) + payload)

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:                                                                    #this while loop makes sure we are receiving n bits at a time 
        c = sock.recv(n - len(buf))
        if not c: raise ConnectionError("Disconnected")
        buf.extend(c)
    return bytes(buf)

def recv_pkt(sock):
    h = recv_exact(sock, 5)                                                                #reads the header
    return h[0:1], recv_exact(sock, struct.unpack("!I", h[1:5])[0])

def build_ctx(host):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                                               #makes it necessary to check certificates    
    ctx.load_verify_locations(CA_CERT)
    return ctx

def connect(host, port):
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(TIMEOUT)
    sock = build_ctx(host).wrap_socket(raw, server_hostname=host)                          #wraps TCP socket with SSL encryption

    sock.connect((host, port))
    log.info(f"TLS OK | cipher={sock.cipher()[0]}")
    return sock

def save_partial(store, path):                                                             #makes a .part file in case of interruption
    with open(path,"wb") as f:
        for idx, data in store.items():
            f.write(struct.pack("!II", idx, len(data))); f.write(data)

def load_partial(path):                                                                     #reads the .part file
    store, have = {}, set()
    try:
        with open(path,"rb") as f:
            while True:
                h = f.read(8)                                                              #reads 8 bytes at a time
                if len(h) < 8: break                                                       
                idx, n = struct.unpack("!II", h); data = f.read(n)                         #unpacks the interrupted chunk index and data length from the header then 
                if len(data) < n: break                                                    #then reads exact number of bytes
                store[idx] = data; have.add(idx)                                           #2nd if handles interrupetd file
    except: pass                                                                           #handles error
    return have, store

class Client:       #just to make it simpler by not havinng to pass host,port and save_dir as arguments for every single file
    def __init__(self, host=SERVER_HOST, port=SERVER_PORT, save_dir="."):                  #saves server address and path where the file si to be stored
        self.host, self.port = host, port
        self.save_dir = os.path.abspath(save_dir)
        os.makedirs(self.save_dir, exist_ok=True)                                          #creates a store directory if it doesnt already exist

    def list_files(self):
        sock = connect(self.host, self.port)
        try:
            send_pkt(sock, PKT_LIST_REQ, b"")                                              #sends a list request with a payload of 0 since we arent sending anything just asking
            t, payload = recv_pkt(sock)
            return json.loads(payload) if t == PKT_LIST_RESP else []                       #if server replies then returns the decoded JSON list of files
        finally: sock.close()                                                              #makes sure the connection is closed

    def download(self, filename):
        final, partial = os.path.join(self.save_dir, filename), os.path.join(self.save_dir, filename+PARTIAL_EXT) #handles the path of both interrupted and completed files
        have, store = (load_partial(partial) if os.path.exists(partial) else (set(), {}))  #if interrupted file then continues from there else starts afresh
        sock = connect(self.host, self.port)
        try:
            send_pkt(sock, PKT_DL_REQ, json.dumps({"filename": filename, "have_chunks": list(have)}).encode()) #requests for chunks while also sending a list of files that we already have
            t, payload = recv_pkt(sock)
            if t == PKT_ERROR: log.error(payload.decode()); return False   #if there is an error then we log it and stop
            meta = json.loads(payload)
            total, file_md5 = meta["total_chunks"], meta["file_md5"]       #extracts number of chunks and the MD5 of the whole file
            log.info(f"Downloading {filename} | {meta['file_size']} bytes | {total} chunks")  #prints download info
            acked, t0, recv_bytes = list(have), time.monotonic(), 0      #tracking variables, acked is the bytes received but yet to be acknowledged, t0 is start time, recv_bytes is bytes received
            while len(have) < total:  #loops until we have every chunk
                try: pt, pl = recv_pkt(sock)   #tries to receive chunks
                except socket.timeout:         #if timeout occurs, acknowledge all the chunks so the server knows what to resend, then continue waiting
                    if acked: send_pkt(sock, PKT_ACK, json.dumps({"acked": acked}).encode()); acked = []
                    continue
                if pt != PKT_DATA: continue    #if packet is not a data chunk then ignore and continue waiting
                idx = struct.unpack("!I", pl[0:4])[0]    #extracts the chunk index from the first 4 bytes(header)
                print(f"[Recieved Chunk from Server]: {idx}")
                chunk_md5, data = pl[8:40].decode(), pl[40:]  #basically means 8-40 bytes is the MD5 hash and the rest is the actual data
                if md5(data) != chunk_md5: continue  #if MD5 of receivedd file does not match with what the server sent, then ignore since server wil resend it later
                store[idx] = data; have.add(idx); acked.append(idx); recv_bytes += len(data) #changing the tracking variables as needed
                if len(acked) >= ACK_BATCH:  #if number of bytes not acknowledges is more than 16(we set this earlier), then we acknowledge those 16 bitsdd
                    send_pkt(sock, PKT_ACK, json.dumps({"acked": acked}).encode()); acked = []
            if acked: send_pkt(sock, PKT_ACK, json.dumps({"acked": acked}).encode()) #acfter loop if there are some bytes<16 we have to acknowledge them also
            with open(final,"wb") as f:  #assembling the file in final
                for i in range(total): f.write(store[i])  #even if chunks arrived in wrong order, store[i] makes sure they are ordered before assembling
            if md5_file(final) != file_md5:  #once full file is assembled, we check for integrity again
                log.error("MD5 mismatch — file corrupted"); os.remove(final); return False  #if error then delete the file and return failure
            if os.path.exists(partial): os.remove(partial)  #dlete the .part file
            elapsed = time.monotonic() - t0 or 0.001 #calculate total time takes
            log.info(f"✔ Done — {recv_bytes/1024:.1f} KB in {elapsed:.2f}s with Throughput: ({recv_bytes/elapsed/1024:.1f} KB/s)") #calculates throughput
            send_pkt(sock, PKT_DONE, b""); return True  #tells server download is complete
        finally: sock.close()  #makes sure to close the connection

if __name__ == "__main__":  #main that runs only if python client.py is executed
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--host", default=SERVER_HOST)
    p.add_argument("--port", default=SERVER_PORT, type=int)
    p.add_argument("--dir", default=".")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("list")
    dl = sub.add_parser("download"); dl.add_argument("filename")
    args = p.parse_args()    #reads whatever is typed into args
    c = Client(args.host, args.port, args.dir) #creates a client instance with those values
    if args.cmd == "list":   #if lists is typed as arguments then a list of all downloadable files is displayed in the correct format
        files = c.list_files()
        print(f"\n{'Filename':<40} {'Size':>10}") ; print("-"*52)
        for f in files: print(f"  {f['name']:<38} {f['size']/1024:>8.1f} KB")
    elif args.cmd == "download":    #if download is typed then download() function is called and return either success of failure
        ok = c.download(args.filename)
        print(f"\n{'Success' if ok else 'Failed'}: {args.filename}")
    else: p.print_help()