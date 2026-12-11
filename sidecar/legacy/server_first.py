"""Server-first / server-response protocol checks through the OUTBOUND sidecar (S3 Do 4).

v0 only proved client-first HTTP. Run in the stock client's network namespace (the
`probe` service), so 127.0.0.1:<port> is the outbound sidecar's plaintext listener.

  mysql  connect and send NOTHING; the MySQL server speaks first (Initial Handshake
         packet, protocol 10). The greeting must cross inbound sidecar -> PQC link ->
         outbound sidecar before the client has sent a byte.
  mqtt   send an MQTT 3.1.1 CONNECT and an MQTT 5 CONNECT (two connections) and read
         CONNACK, return code / reason code 0.

Prints one JSON object per check; exit 0 iff all pass. Standard library only.
"""
import json
import socket
import sys
import time


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"EOF after {len(buf)} of {n} bytes")
        buf += chunk
    return buf


def mysql(port):
    t0 = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=15) as s:
        hdr = recv_exact(s, 4)
        n = hdr[0] | hdr[1] << 8 | hdr[2] << 16
        body = recv_exact(s, n)
    ms = int((time.monotonic() - t0) * 1000)
    ok = body[0] == 0x0A
    ver = body[1:body.index(b"\0", 1)].decode("ascii", "replace") if ok else None
    return {"check": "server-first-mysql-greeting", "ok": ok, "client_bytes_sent": 0, "packet_seq": hdr[3],
            "protocol": body[0], "server_version": ver, "greeting_bytes": 4 + n, "ms_to_greeting": ms}


def _mqtt_connect(level):
    var = b"\x00\x04MQTT" + bytes([level, 0x02]) + b"\x00\x3c"   # clean session, keepalive 60
    if level == 5:
        var += b"\x00"                                           # no properties
    payload = b"\x00\x00"                                        # empty client id (allowed with clean start)
    rem = var + payload
    return bytes([0x10, len(rem)]) + rem


def mqtt(port, level):
    with socket.create_connection(("127.0.0.1", port), timeout=15) as s:
        s.sendall(_mqtt_connect(level))
        head = recv_exact(s, 2)
        body = recv_exact(s, head[1])
        s.sendall(b"\xe0\x00")                                   # DISCONNECT
    code = body[1]                                               # 3.1.1 return code / 5 reason code
    return {"check": f"server-response-mqtt{'311' if level == 4 else '5'}-connack",
            "ok": head[0] == 0x20 and code == 0, "packet_type": head[0], "remaining_length": head[1],
            "session_present": body[0] & 1, "return_code": code}


def main():
    app, port = sys.argv[1], int(sys.argv[2])
    checks = {"mysql": lambda: [mysql(port)], "mqtt": lambda: [mqtt(port, 4), mqtt(port, 5)]}[app]
    ok = True
    try:
        for r in checks():
            print(json.dumps(r))
            ok &= r["ok"]
    except Exception as e:  # report, do not trace back
        print(json.dumps({"check": f"server-first-{app}", "ok": False, "error": type(e).__name__ + ": " + str(e)}))
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
