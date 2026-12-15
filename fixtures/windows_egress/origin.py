"""Bounded synthetic echo and DNS origin for a dedicated Linux lab container."""

import argparse
import asyncio
import ipaddress
import re
import struct
from contextlib import ExitStack

ECHO = 28091
DNS = 28092
QUESTION = re.compile(rb"\x20[0-9a-f]{32}\x06egress\x04test\x00\x00\x10\x00\x01")


def reply(packet, peer, *, dns=False):
    """Only reply to the fixed lab protocol. Send no telemetry out of band."""
    address, port = peer[:2]
    observed = f"{address},{port}".encode("ascii")
    if not dns:
        if not re.fullmatch(rb"VE1 [0-9a-f]{32}\n", packet):
            return None
        return packet[:-1] + b" " + observed + b"\n"

    if packet[2:12] != struct.pack("!5H", 0x0100, 1, 0, 0, 0):
        return None
    if not QUESTION.fullmatch(packet[12:]):
        return None
    txt = bytes([len(observed)]) + observed
    return (
        packet[:2]
        + struct.pack("!5H", 0x8500, 1, 1, 0, 0)
        + packet[12:]
        + struct.pack("!HHHIH", 0xC00C, 16, 1, 0, len(txt))
        + txt
    )


async def serve(bind, sources, seconds):
    def approved(peer):
        return any(ipaddress.ip_address(peer[0]) in source for source in sources)

    async def stream(reader, writer):
        peer = writer.get_extra_info("peername")
        try:
            if not approved(peer):
                return
            while packet := await reader.readline():
                response = reply(packet, peer)
                if not response:
                    return
                writer.write(response)
                await writer.drain()
        except (OSError, ValueError):
            pass
        finally:
            writer.close()

    class Datagram(asyncio.DatagramProtocol):
        def __init__(self, dns):
            self.dns = dns

        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, packet, peer):
            if approved(peer):
                response = reply(packet, peer, dns=self.dns)
                if response:
                    self.transport.sendto(response, peer)

    loop = asyncio.get_running_loop()
    async with await asyncio.start_server(stream, bind, ECHO, limit=128):
        with ExitStack() as stack:
            for port in (ECHO, DNS):
                transport, _ = await loop.create_datagram_endpoint(
                    lambda p=port: Datagram(p == DNS), local_addr=(bind, port)
                )
                stack.callback(transport.close)
            print("Windows egress lab ready", flush=True)
            await asyncio.sleep(seconds)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", type=ipaddress.ip_address, required=True)
    parser.add_argument(
        "--allow-source", action="append", type=ipaddress.ip_network, required=True
    )
    parser.add_argument("--seconds", type=int, default=900)
    args = parser.parse_args()
    if (
        not 0 < args.seconds <= 3600
        or not args.bind.is_private
        or args.bind.is_loopback
        or args.bind.is_link_local
        or args.bind.is_unspecified
        or args.bind.is_multicast
        or any(
            subnet.version != args.bind.version or not subnet.is_private
            for subnet in args.allow_source
        )
    ):
        parser.error(
            "require a private lab bind and source allowlist, lifetime 1–3600s"
        )
    asyncio.run(serve(str(args.bind), args.allow_source, args.seconds))


if __name__ == "__main__":
    main()
