"""HART-IP device simulator for testing.

Runs a UDP server that responds to HART-IP requests with simulated HART responses.
Useful for testing the HART-IP Master plugin without real HART hardware.

Usage:
    python hart_simulator.py [--port 5094] [--host 127.0.0.1]
"""

import argparse
import struct
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from hart_master_protocol import (
    HART_IP_HEADER_LEN,
    HART_IP_MSG_TYPE_REQ,
    HART_IP_MSG_TYPE_RSP,
    HART_IP_MSG_ID_TP_PDU,
    HART_IP_MSG_ID_DIR_PDU,
    HART_DELIMITER_MASTER_SHORT,
    DEFAULT_POLL_ADDRESS,
    DEFAULT_LONG_ADDRESS,
    pack_hart_ip_header,
    unpack_hart_ip_header,
    pack_TP_payload,
    unpack_TP_payload,
 )

# Simulated response data for common HART commands
# Command 0: Read Unique Identifier (HART 5)
# Response data layout (HART 5):
#   Byte 0:   Expanded Device Type (0xFE for HART 5+)
#   Byte 1-2: Extended Device Type Code (uint16 big-endian)
#             High byte = Manufacturer ID, Low byte = Device Type Code
#   Byte 3:   Minimum Number of Preambles
#   Byte 4:   HART Protocol Major Revision (5 for HART 5)
#   Byte 5:   Device Revision
#   Byte 6:   Software Revision
#   Byte 7:   Hardware Revision
#   Byte 8:   Device Flags
#   Byte 9-11: Device ID Number (24-bit)
SIM_CMD0_DATA = bytes(
    [
        0xFE,  # Expanded device type (0xFE = HART 5+)
        0x00,  # Extended device type code high byte (manufacturer ID)
        0x01,  # Extended device type code low byte (device type code)
        0x05,  # Minimum number of preambles
        0x07,  # HART protocol major revision (5 = HART 5)
        0x05,  # Device revision
        0x01,  # Software revision
        0x08,  # Hardware revision
        0x00,  # Device flags
        0x00, 0x00, 0x01,  # Device ID number (24-bit, value = 1)
    ]
)

# Command 1: Read Primary Variable
SIM_CMD1_DATA = bytes(
    [
        0x20,  # Units code (32 = degC)
        0x41, 0xC4, 0x00, 0x00,  # Float32: 24.5
    ]
)

# Command 2: Read Loop Current and Percent of Range
SIM_CMD2_DATA = bytes(
    [
        0x41, 0x20, 0x00, 0x00,  # Current: 10.0 mA (0x41200000)
        0x42, 0x20, 0x00, 0x00,  # Percent: 40.0 (0x42200000)
    ]
)

# Command 3: Read Dynamic Variables
# Response data layout:
#   Byte 0-3: Loop current (float32)
#   next Each dynamic variable = 1 byte units code + 4 bytes float32 (big-endian)
#   Byte 4:   PV Units code
#   Byte 5-8: PV Float32 value
#   Byte 9:   SV Units code
#   Byte 10-13: SV Float32 value
#   Byte 14:  TV Units code
#   Byte 15-18: TV Float32 value
#   Byte 19:  QV Units code
#   Byte 20-23: QV Float32 value
SIM_CMD3_DATA = bytes(
    [
        0x41, 0x20, 0x00, 0x00,  # Loop current Float32: 10.0 mA
        0x20,  # PV Units code (32 = degC)
        0x41, 0xC4, 0x00, 0x00,  # PV Float32: 24.5
        0x39,  # SV Units code (57 = mA)
        0x43, 0x7A, 0x00, 0x00,  # SV Float32: 250.0
        0x39,  # TV Units code (57 = mA)
        0x44, 0xFA, 0x00, 0x00,  # TV Float32: 2000.0
        0x39,  # QV Units code (57 = mA)
        0x44, 0x7A, 0x00, 0x00,  # QV Float32: 1000.0
    ]
)

# Map of command -> (bytes, response_code, device_status)
SIM_DATA = {
    0: (SIM_CMD0_DATA, 0, 0x00),
    1: (SIM_CMD1_DATA, 0, 0x00),
    2: (SIM_CMD2_DATA, 0, 0x00),
    3: (SIM_CMD3_DATA, 0, 0x00),
}


def process_hip_request(data: bytes, ip_addr: tuple) -> bytes:
    """Parse a HART-IP request and return an appropriate simulated response."""
    try:
        header = unpack_hart_ip_header(data[:HART_IP_HEADER_LEN])
        if header["msg_type"] != HART_IP_MSG_TYPE_REQ:
            return None

        req_PDU = data[HART_IP_HEADER_LEN : header["byte_count"]]

        if header["msg_id"] != HART_IP_MSG_ID_TP_PDU:
            rsp_PDU = req_PDU  # Echo back
        else:
            if (header["byte_count"] - HART_IP_HEADER_LEN) < 5:\
                return None  # Invalid HART request
            if req_PDU[0] & 0x80:  # Long address frame (bit 7 set)
                is_short_addr = False
                poll_addr = DEFAULT_POLL_ADDRESS
                long_addr = req_PDU[1:6]
                command = req_PDU[6]  # After delimiter(1) + address(5)
            else:
                is_short_addr = True
                poll_addr = req_PDU[1]
                long_addr = DEFAULT_LONG_ADDRESS
                command = req_PDU[2]  # After delimiter(1) + address(1)

            # Get simulated data for this command
            sim_entry = SIM_DATA.get(command)
            if sim_entry is None:
                # Unknown command - return with error status
                rsp_data, rsp_code, dev_status = b'', 0x40, 0x00
            else:
                rsp_data, rsp_code, dev_status = sim_entry

            rsp_PDU = pack_TP_payload(
                command = command,
                rsp_code = rsp_code,
                dev_status = dev_status,
                data = rsp_data,
                is_short_addr = is_short_addr,
                poll_address = poll_addr,
                long_address = long_addr,
                is_master = False
            )

        # Wrap in HART-IP header
        rsp_header = pack_hart_ip_header(
            version = header["version"],  # Echo back
            msg_type = HART_IP_MSG_TYPE_RSP,
            msg_id = header["msg_id"],  # Echo back
            seq_num = header["seq_num"],  # Echo back
            byte_count = len(rsp_PDU) + HART_IP_HEADER_LEN,
            status = 0,
        )

        return rsp_header + rsp_PDU

    except Exception as e:
        print(f"Error handling request: {e}")
        return None


def main():
    parser = argparse.ArgumentParser(description="HART-IP Device Simulator")
    parser.add_argument("--host", default="127.0.0.1", help="Listen host")
    parser.add_argument("--port", type=int, default=5094, help="Listen port")
    args = parser.parse_args()

    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.host, args.port))
    sock.settimeout(1.0)

    print(f"HART-IP Simulator listening on {args.host}:{args.port}")
    print(f"Supported commands: {sorted(SIM_DATA.keys())}")

    try:
        while True:
            try:
                data, ip_addr = sock.recvfrom(4096)
                print(f"\nReceived {len(data)} bytes from {ip_addr}")

                response = process_hip_request(data, ip_addr)
                if response:
                    sock.sendto(response, ip_addr)

                    if response[2] == HART_IP_MSG_ID_TP_PDU:
                        # Parse for logging
                        parsed = unpack_TP_payload(response[HART_IP_HEADER_LEN:])
                        print(
                            f"  Sent {len(response)} byte response "
                            f"(command {parsed.get('command')}, "
                            f"data={len(parsed.get('data', b''))} bytes)"
                        )
                else:
                    print("  Could not parse request, no response sent")

            except socket.timeout:
                continue
            except KeyboardInterrupt:
                break

    finally:
        sock.close()
        print("Simulator stopped.")


if __name__ == "__main__":
    main()
