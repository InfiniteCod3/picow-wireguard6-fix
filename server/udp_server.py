import asyncio


class SensorProtocol(asyncio.DatagramProtocol):
    def datagram_received(self, data, addr):
        message = data.decode("utf-8", errors="replace").rstrip("\r\n")
        print(f"Received {message!r} from {addr}")


async def main():
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        SensorProtocol,
        local_addr=("::", 4848),
    )
    try:
        await asyncio.Future()
    finally:
        transport.close()


if __name__ == "__main__":
    asyncio.run(main())
