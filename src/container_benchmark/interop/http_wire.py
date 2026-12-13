"""Bounded single-stream HTTP/2 origin for interop content checks."""

import struct
import time

from .http_processing import exact, frame, read_frame

CHUNK = 16 * 1024
MAX_REQUEST_BYTES = 2 * 1024**2


class Wire:
    """Serve a single H2 stream without a dynamic header table."""

    def __init__(self, wire):
        self.wire = wire
        self.deadline = time.monotonic() + 5
        self.initial_window = self.connection_window = self.stream_window = 65535
        self.stream = 0
        self.events = 0
        from hpack import Decoder, Encoder

        self.encoder, self.decoder = Encoder(), Decoder(max_header_list_size=32768)
        self.encoder.header_table_size = 0
        if exact(wire, 24) != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
            raise ValueError("HTTP origin requires an H2 preface")
        self.send(frame(4, 0, 0, struct.pack("!HI", 1, 0)))

    def timeout(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("finite HTTP task deadline")
        self.wire.settimeout(remaining)

    def send(self, data):
        self.timeout()
        self.wire.sendall(data)

    def incoming(self, *, return_credit=False):
        while True:
            self.timeout()
            kind, flags, stream, data = read_frame(self.wire)
            self.events += 1
            if self.events > 2048:
                raise ValueError("HTTP task frame budget exceeded")
            if kind == 4:
                if (
                    stream
                    or flags not in (0, 1)
                    or flags == 1
                    and data
                    or len(data) % 6
                ):
                    raise ValueError("invalid H2 SETTINGS")
                if flags:
                    self.decoder.max_allowed_table_size = 0
                else:
                    for offset in range(0, len(data), 6):
                        key, value = struct.unpack("!HI", data[offset : offset + 6])
                        if key == 1 and value != 0:
                            # We always encode an empty table, regardless of a
                            # peer allowing a larger table; this is legal.
                            continue
                        if key == 4:
                            if value > 2**31 - 1:
                                raise ValueError("invalid H2 stream window")
                            self.stream_window += value - self.initial_window
                            self.initial_window = value
                    self.send(frame(4, 1, 0))
                continue
            if kind == 8:
                if len(data) != 4:
                    raise ValueError("invalid H2 WINDOW_UPDATE")
                amount = int.from_bytes(data, "big") & (2**31 - 1)
                if not amount:
                    raise ValueError("zero H2 WINDOW_UPDATE")
                if stream == 0:
                    self.connection_window += amount
                elif stream == self.stream:
                    self.stream_window += amount
                if max(self.connection_window, self.stream_window) > 2**31 - 1:
                    raise ValueError("H2 send window overflow")
                if (
                    return_credit
                    and min(self.connection_window, self.stream_window) > 0
                ):
                    return None
                continue
            if kind == 6:
                if stream or len(data) != 8:
                    raise ValueError("invalid H2 PING")
                if not flags & 1:
                    self.send(frame(6, 1, 0, data))
                continue
            if kind in (3, 7):
                raise ValueError("H2 task reset")
            return kind, flags, stream, data

    def start(self, headers, *, body=False):
        self.events = 0
        block = self.encoder.encode(headers, huffman=False)
        if len(block) > 16384:
            raise ValueError("HTTP fixture headers exceed one frame")
        self.send(frame(1, 4 | int(not body), self.stream, block))

    def headers(self):
        self.events = 0
        kind, flags, stream, data = self.incoming()
        if kind != 1 or not stream & 1 or flags & 0x28:
            raise ValueError("expected bounded H2 HEADERS")
        if stream <= self.stream:
            raise ValueError("H2 client stream was reused")
        self.stream, self.stream_window = stream, self.initial_window
        ended = bool(flags & 1)
        block = bytearray(data)
        while not flags & 4:
            self.timeout()
            kind, flags, next_stream, data = read_frame(self.wire)
            self.events += 1
            if self.events > 2048:
                raise ValueError("HTTP header frame budget exceeded")
            if kind != 9 or next_stream != self.stream:
                raise ValueError("invalid H2 continuation")
            block.extend(data)
            if len(block) > 32768:
                raise ValueError("H2 header block exceeded bounds")
        self.header_end = ended
        values = list(self.decoder.decode(bytes(block)))
        if len(values) > 100:
            raise ValueError("HTTP header count exceeded bounds")
        return dict(values)

    def send_body(self, chunks, expected):
        sent = 0
        for original in chunks:
            if not original or len(original) > CHUNK or sent + len(original) > expected:
                raise ValueError("HTTP send body exceeded bounds")
            offset = 0
            while offset < len(original):
                while min(self.connection_window, self.stream_window) <= 0:
                    if self.incoming(return_credit=True) is not None:
                        raise ValueError(
                            "unexpected H2 payload while waiting for credit"
                        )
                size = min(
                    len(original) - offset, self.connection_window, self.stream_window
                )
                data = original[offset : offset + size]
                end = sent + len(data) == expected
                self.send(frame(0, int(end), self.stream, data))
                self.connection_window -= len(data)
                self.stream_window -= len(data)
                sent, offset = sent + len(data), offset + len(data)
        if sent != expected:
            raise ValueError("HTTP send body incomplete")

    def receive_body(self, expected, consume):
        if not 0 <= expected <= MAX_REQUEST_BYTES:
            raise ValueError("HTTP receive body exceeded bounds")
        received = 0
        ended = self.header_end
        while received < expected or not ended:
            kind, flags, stream, data = self.incoming()
            if kind != 0 or stream != self.stream or flags & ~1:
                raise ValueError("unexpected H2 body frame")
            ended = bool(flags & 1)
            if (
                (not data and not ended)
                or len(data) > CHUNK
                or received + len(data) > expected
            ):
                raise ValueError("HTTP receive body length differs")
            if data:
                consume(data)
                received += len(data)
                value = struct.pack("!I", len(data))
                self.send(frame(8, 0, 0, value) + frame(8, 0, self.stream, value))
            if ended and received != expected:
                raise ValueError("HTTP body ended early")
        return received
