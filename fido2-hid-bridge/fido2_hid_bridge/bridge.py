#!/usr/bin/env python3

import asyncio
import logging
import argparse
import signal

from fido2_hid_bridge.ctap_hid_device import CTAPHIDDevice


async def run_device(device: CTAPHIDDevice) -> None:
    """Start the bridge and wait until cancelled."""
    await device.start()


def main():
    parser = argparse.ArgumentParser(
        description='Relay USB-HID packets to PC/SC', allow_abbrev=False
    )
    parser.add_argument(
        '--debug',
        action='store_const',
        const=logging.DEBUG,
        default=logging.INFO,
        help='Enable debug messages',
    )
    args = parser.parse_args()
    logging.basicConfig(level=args.debug)
    # Silence python-uhid's default UHID_INPUT2 raw hex packet logging (prevents PII/journal flood).
    logging.getLogger('UHIDDevice').setLevel(logging.WARNING)
    logging.getLogger('AsyncioBlockingUHID').setLevel(logging.WARNING)
    logging.getLogger('BoundedAsyncioUHID').setLevel(logging.WARNING)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    device = CTAPHIDDevice(loop=loop)

    def _shutdown() -> None:
        logging.info("Shutting down fido2-hid-bridge...")
        device.stop()
        loop.stop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _shutdown)
        except NotImplementedError:
            pass

    try:
        loop.run_until_complete(run_device(device))
        loop.run_forever()
    finally:
        device.stop()
        loop.close()


if __name__ == '__main__':
    main()
