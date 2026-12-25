import base64
import json
import re
import struct


API_MIN_REVISION = 24
API_REVISION = 31
CONTROL_PROTOCOL = "rex.control.v1"
DATA_PROTOCOL = "rex.data.terminal.v1"
SNAPSHOT_HEADER = b"GHOSTSNP\x01\x00"
SNAPSHOT_RECORD = struct.Struct("<HII")
FINISH = 6
FINISH_CRC = 0x3e53eb3e
MAX_RECORD = 64 * 1024 * 1024
MAX_APC = 64 * 1024
MAX_REPLY = 64 * 1024
ST = b"\x1b\\"
REPLY = re.compile(
    rb"\x1b\[(?:\??[0-9]+;[0-9]+R|\??[0-9]+(?:;[0-9]+)*n|[?>][0-9]+(?:;[0-9]*)*c|\?[0-9]+u"
    rb"|\??[0-9]+;[0-9]+\$y|[468];[0-9]+;[0-9]+t)"
    rb"|\x1bP(?:>\||[01][+$]r)[^\x1b]*\x1b\\"
    rb"|\x1b\]4;[0-9]+;rgb:[0-9a-fA-F]{1,4}(?:/[0-9a-fA-F]{1,4}){2}(?:\x07|\x1b\\)"
    rb"|\x1b_G[iIp]=[0-9]+(?:,[iIp]=[0-9]+)*;[ -~]*\x1b\\"
)
PARTIAL_REPLY = re.compile(
    rb"\x1b(?:\[[?>]?[0-9;]*\$?|P(?:>(?:\|[^\x1b]*\x1b?)?|[01](?:[+$](?:r[^\x1b]*\x1b?)?)?)?"
    rb"|\](?:4(?:;[0-9]*(?:;[^\x1b\x07]*\x1b?)?)?)?|_(?:G[^\x1b]*\x1b?)?)?\Z"
)


class ProtocolError(Exception):
    pass


def DataHello(ticket):
    if not isinstance(ticket, str) or not re.fullmatch(r"[A-Za-z0-9_-]{22}", ticket):
        raise ProtocolError("invalid Rex data ticket")
    return b"\x01" + base64.urlsafe_b64decode(ticket + "==")


def DataResume(token, offset):
    return b"\x02" + token + struct.pack("<Q", offset)


def DataWelcome(message):
    if not isinstance(message, bytes) or len(message) != 32 or message[0] != 0x81:
        raise ProtocolError("invalid Rex data WELCOME")
    nonce = struct.unpack_from("<Q", message, 24)[0]
    if message[17:20] != b"\0\0\0" or not nonce:
        raise ProtocolError("invalid Rex data WELCOME fields")
    return message[1:17], nonce


class TerminalDemux:
    def __init__(self, nonce, checkNonce=True):
        self.nonce = nonce
        self.live = False
        self.snapshotHeader = bytearray()
        self.needEnvelope = True
        self.skipRecord = 0
        self.apcPrefix = b"\x1b_rex1;"
        if checkNonce:
            self.apcPrefix += str(nonce).encode("ascii") + b";"
        self.checkNonce = checkNonce
        self.apcPending = b""
        self.apcPayload = None
        self.events = []

    def Feed(self, data):
        self.events.clear()
        cursor = 0
        while not self.live and cursor < len(data):
            if self.skipRecord:
                count = min(self.skipRecord, len(data) - cursor)
                self.skipRecord -= count
                cursor += count
                continue
            count = min(10 - len(self.snapshotHeader), len(data) - cursor)
            self.snapshotHeader.extend(data[cursor:cursor + count])
            cursor += count
            if len(self.snapshotHeader) < 10:
                break
            if self.needEnvelope:
                if self.snapshotHeader != SNAPSHOT_HEADER:
                    raise ProtocolError("expected a Ghostty v1 terminal snapshot")
                self.needEnvelope = False
            else:
                tag, size, crc = SNAPSHOT_RECORD.unpack(self.snapshotHeader)
                if tag == FINISH:
                    if size or crc != FINISH_CRC:
                        raise ProtocolError("invalid Ghostty FINISH record")
                    self.live = True
                elif size > MAX_RECORD:
                    raise ProtocolError("Ghostty snapshot record exceeds parser limit")
                self.skipRecord = size
            self.snapshotHeader.clear()
        return self.StripApc(data[cursor:]) if self.live else b""

    def StripApc(self, data):
        data = self.apcPending + data
        self.apcPending = b""
        output = bytearray()
        cursor = 0
        while cursor < len(data):
            if self.apcPayload is not None:
                end = data.find(ST, cursor)
                if end < 0:
                    if data.endswith(b"\x1b"):
                        self.apcPending = b"\x1b"
                    self.apcPayload.extend(data[cursor:len(data) - len(self.apcPending)])
                    if len(self.apcPayload) > MAX_APC:
                        raise ProtocolError("Rex APC exceeds parser limit")
                    break
                self.apcPayload.extend(data[cursor:end])
                if len(self.apcPayload) > MAX_APC:
                    raise ProtocolError("Rex APC exceeds parser limit")
                payload = self.apcPayload if self.checkNonce else self.apcPayload.partition(b";")[2]
                self.apcPayload = None
                try:
                    event = json.loads(payload)
                except ValueError:
                    event = None
                if isinstance(event, dict):
                    self.events.append(event)
                cursor = end + len(ST)
                continue
            start = data.find(self.apcPrefix, cursor)
            if start >= 0:
                output.extend(data[cursor:start])
                self.apcPayload = bytearray()
                cursor = start + len(self.apcPrefix)
                continue
            start = data.rfind(b"\x1b", max(cursor, len(data) - len(self.apcPrefix) + 1))
            if start >= 0 and self.apcPrefix.startswith(data[start:]):
                self.apcPending = data[start:]
                output.extend(data[cursor:start])
            else:
                output.extend(data[cursor:])
            break
        return bytes(output)


class DisplayReplies:
    def __init__(self):
        self.pending = b""

    def Feed(self, data):
        data = self.pending + data
        self.pending = b""
        if partial := PARTIAL_REPLY.search(data, max(0, len(data) - MAX_REPLY)):
            self.pending = partial[0]
            data = data[:partial.start()]
        return REPLY.sub(b"", data)

    def Flush(self):
        pending, self.pending = self.pending, b""
        return pending
