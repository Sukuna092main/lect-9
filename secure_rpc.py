import argparse
import base64
import hashlib
import hmac
import json
import secrets
import shlex
import socket
import socketserver
import sys
import threading
import time

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HOST = "127.0.0.1"
KDC_PORT = 9001
SERVER_PORT = 9002
LIMIT = 1024 * 1024
TICKET_TTL = 300  # seconds (Denning-Sacco freshness window)

# Note: static lab master keys for simulation; production deployments load keys from KMS/HSM.
KEYS = {
    "Client_Alice": hashlib.sha256(b"alice-master-key-lab9").digest(),
    "Server_Bob": hashlib.sha256(b"bob-master-key-lab9").digest(),
}


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError("Expected base64 string")
    return base64.b64decode(text.encode("ascii"), validate=True)


def derive_subkeys(master_key: bytes) -> tuple[bytes, bytes]:
    k_enc = hashlib.sha256(master_key + b":enc").digest()
    k_mac = hashlib.sha256(master_key + b":mac").digest()
    return k_enc, k_mac


def seal(key: bytes, payload: dict, aad: bytes = b"") -> dict:
    """Encrypt-then-MAC: AES-256-CBC (PKCS7) + HMAC-SHA256 over aad|iv|ct."""
    k_enc, k_mac = derive_subkeys(key)
    iv = secrets.token_bytes(16)
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    padder = padding.PKCS7(128).padder()
    padded = padder.update(raw) + padder.finalize()
    enc = Cipher(algorithms.AES(k_enc), modes.CBC(iv)).encryptor()
    ct = enc.update(padded) + enc.finalize()
    mac = hmac.new(k_mac, aad + iv + ct, hashlib.sha256).digest()
    return {"iv": b64e(iv), "ct": b64e(ct), "hmac": b64e(mac)}


def open_box(key: bytes, box: dict, aad: bytes = b"") -> dict:
    """Verify HMAC first (constant-time), then AES-256-CBC decrypt."""
    if not isinstance(box, dict) or not {"iv", "ct", "hmac"} <= box.keys():
        raise ValueError("Malformed encrypted envelope")
    k_enc, k_mac = derive_subkeys(key)
    iv, ct, mac = b64d(box["iv"]), b64d(box["ct"]), b64d(box["hmac"])
    if len(iv) != 16 or not ct or len(ct) % 16 != 0:
        raise ValueError("Invalid IV or ciphertext block length")
    expected = hmac.new(k_mac, aad + iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        raise PermissionError("HMAC_INVALID")
    dec = Cipher(algorithms.AES(k_enc), modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    raw = unpadder.update(padded) + unpadder.finalize()
    return json.loads(raw.decode("utf-8"))


def send_json(port: int, msg: dict, timeout: float = 3.0) -> dict:
    with socket.create_connection((HOST, port), timeout=timeout) as sock:
        sock.sendall((json.dumps(msg) + "\n").encode("utf-8"))
        line = sock.makefile("rb").readline(LIMIT)
        if not line:
            raise ConnectionError(f"Port {port} closed connection")
        return json.loads(line.decode("utf-8"))


class JsonTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def make_handler(dispatch):
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            line = self.rfile.readline(LIMIT)
            if not line:
                return
            try:
                req = json.loads(line.decode("utf-8"))
                if not isinstance(req, dict):
                    raise ValueError("Request must be a JSON object")
                resp = dispatch(req)
            except PermissionError as exc:
                resp = {"ok": False, "error": str(exc)}
            except Exception as exc:
                resp = {"ok": False, "error": str(exc)}
            self.wfile.write((json.dumps(resp) + "\n").encode("utf-8"))

    return Handler


def run_kdc(port: int):
    def handle(req: dict) -> dict:
        if req.get("type") != "KEY_REQ":
            raise ValueError("Unknown KDC request type")
        client = req.get("client")
        server = req.get("server")
        r_a = req.get("nonce")
        if client not in KEYS or server not in KEYS or not isinstance(r_a, int):
            raise ValueError("Unknown principal or invalid nonce")

        k_ab = secrets.token_bytes(32)
        ticket = seal(
            KEYS[server],
            {"k_ab": b64e(k_ab), "client": client, "ts": time.time()},
            aad=server.encode("utf-8"),
        )
        reply_box = seal(
            KEYS[client],
            {"nonce": r_a, "server": server, "k_ab": b64e(k_ab), "ticket": ticket},
            aad=client.encode("utf-8"),
        )
        print(f"[KDC] Ticket_Bob Generated | Session Key K_AB Created.", flush=True)
        return {"ok": True, "box": reply_box}

    with JsonTCPServer((HOST, port), make_handler(handle)) as srv:
        print(f"[KDC] Listening on {HOST}:{port}", flush=True)
        srv.serve_forever()


def run_server(port: int, name: str = "Server_Bob"):
    lock = threading.Lock()
    store: dict[str, object] = {}
    pending: dict[str, dict] = {}
    # Note: in-memory nonce set for lab simulation; production systems use a bounded TTL sliding window.
    sessions: dict[str, dict] = {}

    def handle(req: dict) -> dict:
        rtype = req.get("type")

        if rtype == "AUTH_INIT":
            ticket = open_box(KEYS[name], req.get("ticket"), aad=name.encode("utf-8"))
            if abs(time.time() - float(ticket["ts"])) > TICKET_TTL:
                raise PermissionError("TICKET_EXPIRED")
            k_ab = b64d(ticket["k_ab"])
            auth = open_box(k_ab, req.get("auth"), aad=b"AUTH_INIT")
            if not isinstance(auth.get("r_a"), int):
                raise ValueError("Invalid client nonce")

            sid = secrets.token_hex(12)
            r_b = secrets.randbelow(90000) + 10000
            with lock:
                pending[sid] = {"k_ab": k_ab, "client": ticket["client"], "r_b": r_b}
            challenge = seal(k_ab, {"r_b": r_b}, aad=sid.encode("utf-8"))
            return {"ok": True, "session_id": sid, "challenge": challenge}

        if rtype == "AUTH_VERIFY":
            sid = req.get("session_id")
            if not isinstance(sid, str):
                raise ValueError("Missing session_id")
            with lock:
                entry = pending.pop(sid, None)
            if not entry:
                raise PermissionError("UNKNOWN_OR_USED_SESSION")
            resp = open_box(entry["k_ab"], req.get("response"), aad=sid.encode("utf-8"))
            if resp.get("r_b_minus_1") != entry["r_b"] - 1:
                raise PermissionError("CHALLENGE_FAILED")
            with lock:
                sessions[sid] = {
                    "k_ab": entry["k_ab"],
                    "client": entry["client"],
                    "seen_nonces": set(),
                }
            print(
                f"[SERVER] Ticket_Bob Decrypted | Nonce Challenge R_B = {entry['r_b']} Verified.",
                flush=True,
            )
            return {"ok": True}

        if rtype == "RPC":
            sid = req.get("session_id")
            with lock:
                sess = sessions.get(sid) if isinstance(sid, str) else None
            if not sess:
                raise PermissionError("INVALID_SESSION")
            try:
                rpc = open_box(sess["k_ab"], req.get("box"), aad=sid.encode("utf-8"))
            except PermissionError:
                print("[SERVER] SECURITY ALERT | HMAC Verification Failed (Tampering Detected)!", flush=True)
                raise

            nonce = rpc.get("nonce")
            if not isinstance(nonce, str) or not nonce:
                raise ValueError("Missing RPC nonce")
            with lock:
                if nonce in sess["seen_nonces"]:
                    print(f"[SERVER] SECURITY ALERT | Replay Detected for Nonce={nonce}! Rejected.", flush=True)
                    raise PermissionError("REPLAY_DETECTED")
                sess["seen_nonces"].add(nonce)

                op = rpc.get("op")
                key = rpc.get("key")
                if not isinstance(key, str) or not key:
                    raise ValueError("Invalid key")
                if op == "Write":
                    store[key] = rpc.get("value")
                    result = {"status": "WRITTEN", "key": key, "value": store[key]}
                elif op == "Read":
                    result = {"status": "OK", "key": key, "value": store.get(key)}
                else:
                    raise ValueError("Unsupported RPC op")

            print("[SERVER] HMAC Verified OK | Decrypted RPC Execution Successful.", flush=True)
            reply = seal(sess["k_ab"], {"nonce": nonce, "result": result}, aad=sid.encode("utf-8"))
            return {"ok": True, "box": reply}

        raise ValueError("Unknown server request type")

    with JsonTCPServer((HOST, port), make_handler(handle)) as srv:
        print(f"[SERVER] {name} listening on {HOST}:{port}", flush=True)
        srv.serve_forever()


def establish_session(kdc_port: int, server_port: int, client: str = "Client_Alice", server: str = "Server_Bob"):
    r_a = secrets.randbelow(90000) + 10000
    print(f"[CLIENT] Requesting Session Key for {server} from KDC (Nonce R_A = {r_a})...", flush=True)
    kdc_resp = send_json(kdc_port, {"type": "KEY_REQ", "client": client, "server": server, "nonce": r_a})
    if not kdc_resp.get("ok"):
        raise RuntimeError(f"KDC error: {kdc_resp.get('error')}")

    data = open_box(KEYS[client], kdc_resp["box"], aad=client.encode("utf-8"))
    if data["nonce"] != r_a or data["server"] != server:
        raise PermissionError("KDC response mismatch")
    k_ab = b64d(data["k_ab"])
    ticket = data["ticket"]
    print(f"[CLIENT] Decrypted Response | Ticket_Bob Forwarded to {server}.", flush=True)

    init_resp = send_json(
        server_port,
        {"type": "AUTH_INIT", "ticket": ticket, "auth": seal(k_ab, {"r_a": r_a}, aad=b"AUTH_INIT")},
    )
    if not init_resp.get("ok"):
        raise RuntimeError(f"AUTH_INIT failed: {init_resp.get('error')}")

    sid = init_resp["session_id"]
    r_b = open_box(k_ab, init_resp["challenge"], aad=sid.encode("utf-8"))["r_b"]
    verify_resp = send_json(
        server_port,
        {
            "type": "AUTH_VERIFY",
            "session_id": sid,
            "response": seal(k_ab, {"r_b_minus_1": r_b - 1}, aad=sid.encode("utf-8")),
        },
    )
    if not verify_resp.get("ok"):
        raise RuntimeError(f"AUTH_VERIFY failed: {verify_resp.get('error')}")
    print(f"[CLIENT] Secure Channel Established with {server}!", flush=True)
    return sid, k_ab


def send_rpc(server_port: int, sid: str, k_ab: bytes, op: str, key: str, value=None) -> tuple[dict, dict]:
    nonce = secrets.token_hex(8)
    payload = {"op": op, "key": key, "value": value, "nonce": nonce}
    packet = {"type": "RPC", "session_id": sid, "box": seal(k_ab, payload, aad=sid.encode("utf-8"))}
    args_str = f"'{key}', {value!r}" if op == "Write" else f"'{key}'"
    print(f"[CLIENT] Executing Secure RPC: {op}({args_str}) | Encrypted Payload + HMAC Sent.", flush=True)
    resp = send_json(server_port, packet)
    if not resp.get("ok"):
        raise PermissionError(resp.get("error", "RPC failed"))
    plain = open_box(k_ab, resp["box"], aad=sid.encode("utf-8"))
    if plain.get("nonce") != nonce:
        raise PermissionError("Response nonce mismatch")
    return plain["result"], packet


def run_interactive_client(kdc_port: int, server_port: int):
    sid, k_ab = establish_session(kdc_port, server_port)
    last_packet: dict | None = None
    print("Commands: write <key> <value> | read <key> | tamper | replay | quit", flush=True)
    while True:
        try:
            parts = shlex.split(input("secure-rpc> "))
        except (EOFError, KeyboardInterrupt):
            break
        if not parts:
            continue
        cmd = parts[0]
        if cmd == "quit" and len(parts) == 1:
            break
        try:
            if cmd == "write" and len(parts) == 3:
                res, last_packet = send_rpc(server_port, sid, k_ab, "Write", parts[1], parts[2])
                print(f"[CLIENT] Write Result: {res}", flush=True)
            elif cmd == "read" and len(parts) == 2:
                res, last_packet = send_rpc(server_port, sid, k_ab, "Read", parts[1])
                print(f"[CLIENT] Read Result: {res}", flush=True)
            elif cmd == "tamper" and len(parts) == 1:
                if not last_packet:
                    print("[CLIENT] Run a write or read first to capture a packet.", flush=True)
                    continue
                tampered = json.loads(json.dumps(last_packet))
                ct_bytes = bytearray(b64d(tampered["box"]["ct"]))
                ct_bytes[0] ^= 0x01
                tampered["box"]["ct"] = b64e(bytes(ct_bytes))
                print(f"[CLIENT] Sending 1-bit tampered packet -> {send_json(server_port, tampered)}", flush=True)
            elif cmd == "replay" and len(parts) == 1:
                if not last_packet:
                    print("[CLIENT] Run a write or read first to capture a packet.", flush=True)
                    continue
                print(f"[CLIENT] Replaying captured packet -> {send_json(server_port, last_packet)}", flush=True)
            else:
                print("Usage: write <key> <value> | read <key> | tamper | replay | quit", flush=True)
        except Exception as exc:
            print(f"[CLIENT] ERROR: {exc}", flush=True)


def main():
    parser = argparse.ArgumentParser(description="Lect 09: Secure RPC & KDC Authentication Proxy Simulator")
    sub = parser.add_subparsers(dest="role", required=True)

    p_kdc = sub.add_parser("kdc")
    p_kdc.add_argument("--port", type=int, default=KDC_PORT)

    p_srv = sub.add_parser("server")
    p_srv.add_argument("--port", type=int, default=SERVER_PORT)

    p_cli = sub.add_parser("client")
    p_cli.add_argument("--kdc-port", type=int, default=KDC_PORT)
    p_cli.add_argument("--server-port", type=int, default=SERVER_PORT)

    args = parser.parse_args()
    if args.role == "kdc":
        run_kdc(args.port)
    elif args.role == "server":
        run_server(args.port)
    elif args.role == "client":
        run_interactive_client(args.kdc_port, args.server_port)


if __name__ == "__main__":
    main()
