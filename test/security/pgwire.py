"""
Tiny PostgreSQL v3 wire-protocol client: just enough to
  * authenticate with SASL OAUTHBEARER (any raw token, even malformed ones
    that libpq would refuse to send), cleartext password, or trust
  * run simple queries and return rows as lists of str/None

Used by run_security_tests.py; no third-party dependencies.
"""
import socket
import struct


class PGError(Exception):
    def __init__(self, fields):
        self.fields = fields
        super().__init__(f"{fields.get('S', '?')} {fields.get('C', '?')}: {fields.get('M', '')}")

    @property
    def sqlstate(self):
        return self.fields.get("C")


def _cstr(s: str) -> bytes:
    return s.encode() + b"\0"


class Conn:
    def __init__(self, host, port, user, database, token=None, password=None,
                 options=None, timeout=30):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.params = {}
        params = _cstr("user") + _cstr(user) + _cstr("database") + _cstr(database)
        if options:
            params += _cstr("options") + _cstr(options)
        params += b"\0"
        body = struct.pack("!I", 196608) + params
        self.sock.sendall(struct.pack("!I", len(body) + 4) + body)
        self._auth(token, password)

    # -- low level ---------------------------------------------------------
    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("server closed connection")
            buf += chunk
        return buf

    def _read(self):
        t = self._recv_exact(1)
        (ln,) = struct.unpack("!I", self._recv_exact(4))
        return t, self._recv_exact(ln - 4)

    def _send(self, t: bytes, payload: bytes):
        self.sock.sendall(t + struct.pack("!I", len(payload) + 4) + payload)

    @staticmethod
    def _err(payload):
        fields = {}
        for part in payload.split(b"\0"):
            if part:
                fields[chr(part[0])] = part[1:].decode(errors="replace")
        return PGError(fields)

    # -- auth --------------------------------------------------------------
    def _auth(self, token, password):
        while True:
            t, p = self._read()
            if t == b"E":
                raise self._err(p)
            if t == b"R":
                (code,) = struct.unpack("!I", p[:4])
                if code == 0:
                    continue
                if code == 3:  # cleartext
                    self._send(b"p", _cstr(password or ""))
                elif code == 10:  # SASL
                    mechs = [m.decode() for m in p[4:].split(b"\0") if m]
                    if "OAUTHBEARER" not in mechs:
                        raise RuntimeError(f"server offers {mechs}")
                    tok = token if isinstance(token, bytes) else (token or "").encode()
                    data = b"n,,\x01auth=Bearer " + tok + b"\x01\x01"
                    self._send(b"p", _cstr("OAUTHBEARER") + struct.pack("!i", len(data)) + data)
                elif code == 11:  # SASLContinue => failure JSON; abort exchange
                    self.sasl_error = p[4:]
                    self._send(b"p", b"\x01")
                elif code == 12:
                    continue
                else:
                    raise RuntimeError(f"unsupported auth code {code}")
            elif t == b"S":
                k, v, _ = p.split(b"\0", 2)
                self.params[k.decode()] = v.decode()
            elif t == b"K":
                pass
            elif t == b"N":
                pass
            elif t == b"Z":
                return

    # -- queries -----------------------------------------------------------
    def query(self, sql):
        self._send(b"Q", _cstr(sql))
        rows, err = [], None
        while True:
            t, p = self._read()
            if t == b"D":
                (n,) = struct.unpack("!H", p[:2])
                off, row = 2, []
                for _ in range(n):
                    (ln,) = struct.unpack("!i", p[off:off + 4])
                    off += 4
                    if ln < 0:
                        row.append(None)
                    else:
                        row.append(p[off:off + ln].decode())
                        off += ln
                rows.append(row)
            elif t == b"E":
                err = self._err(p)
            elif t == b"Z":
                if err:
                    raise err
                return rows

    def scalar(self, sql):
        r = self.query(sql)
        return r[0][0] if r else None

    def close(self):
        try:
            self._send(b"X", b"")
        finally:
            self.sock.close()
