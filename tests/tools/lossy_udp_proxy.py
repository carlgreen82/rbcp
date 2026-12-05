"""UDP impairment proxy: forwards LISTEN -> TARGET with loss, delay and jitter
(jitter causes reordering). One upstream socket per client address, so each
QUIC connection keeps its own 4-tuple."""
import asyncio, random, sys
listen_port, target_port = int(sys.argv[1]), int(sys.argv[2])
LOSS, DELAY, JITTER = float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
stats = {"fwd": 0, "drop": 0}

def impair(loop, send):
    if random.random() < LOSS:
        stats["drop"] += 1
        return
    stats["fwd"] += 1
    loop.call_later(DELAY + random.uniform(0, JITTER), send)

class Upstream(asyncio.DatagramProtocol):
    def __init__(self, front, client): self.front, self.client = front, client
    def connection_made(self, t): self.t = t
    def datagram_received(self, data, addr):
        loop = asyncio.get_running_loop()
        impair(loop, lambda: self.front.t.sendto(data, self.client))

class Front(asyncio.DatagramProtocol):
    def __init__(self): self.ups = {}
    def connection_made(self, t): self.t = t
    def datagram_received(self, data, addr):
        loop = asyncio.get_running_loop()
        if addr not in self.ups:
            self.ups[addr] = None
            async def mk():
                t, p = await loop.create_datagram_endpoint(lambda: Upstream(self, addr), remote_addr=("127.0.0.1", target_port))
                self.ups[addr] = p
                impair(loop, lambda: p.t.sendto(data))
            loop.create_task(mk()); return
        p = self.ups[addr]
        if p: impair(loop, lambda: p.t.sendto(data))

async def main():
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(Front, local_addr=("127.0.0.1", listen_port))
    while True:
        await asyncio.sleep(5)
        print(f"proxy: forwarded {stats['fwd']} dropped {stats['drop']}", file=sys.stderr, flush=True)
asyncio.run(main())
