"""HART-IP protocol framing: pack/unpack HART-IP headers and HART message frames.

Implements the HART-IP transport layer (UDP/TCP wrapper) and the HART message
frame format (TP-DLL PDU mode).

HART-IP Header (8 bytes):
  Offset  Size  Field
  0       1     Version (typically 0x01)
  1       1     MessageType (req; rsp; pub)
  2       1     MessageID (init; close; keep_alive; TP_PDU; D_PDU; audit_log)
  3       1     Status
  5       2     SequenceNumber
  7       2     ByteCount (length of the HART message that follows)

HART Message Frame (Message ID = 3: TP-DLL payload):
  Delimiter: 1 byte (0x82 = master request long-frame, 0x86 = slave response long-frame)
  Address:   5 bytes (long address mode)
  Command:   1 byte
  ByteCount: 1 byte
  [Status]:  2 bytes (response only: communication status + device status)
  Data:      0-253 bytes
  Checksum:  1 byte (XOR from Delimiter to end of Data)
"""

import struct
from functools import reduce
from operator import xor

# HART-IP defaults
HART_IP_DEFAULT_PORT = 5094
HART_IP_DEFAULT_VERSION = 0x01
HART_IP_HEADER_LEN = 8

# HART-IP message types
HART_IP_MSG_TYPE_REQ = 0x00  # Request
HART_IP_MSG_TYPE_RSP = 0x01  # Response
HART_IP_MSG_TYPE_PUB = 0x02  # Publish

# HART-IP message IDs
HART_IP_MSG_ID_INIT = 0x00  # Session initial
HART_IP_MSG_ID_CLOSE = 0x01  # Session close
HART_IP_MSG_ID_KEEP_ALIVE = 0x02  # Keep alive
HART_IP_MSG_ID_TP_PDU = 0x03  # TP-DLL PDU
HART_IP_MSG_ID_DIR_PDU = 0x04  # Direct PDU
HART_IP_MSG_ID_AUDIT_LOG = 0x05  # Audit log

# HART delimiter bytes
HART_DELIMITER_MASTER_LONG = 0x82  # Master to slave, long frame
HART_DELIMITER_SLAVE_LONG = 0x86  # Slave to master, long frame
HART_DELIMITER_MASTER_SHORT = 0x02  # Master to slave, short frame
HART_DELIMITER_SLAVE_SHORT = 0x06  # Slave to master, short frame

# HART master type
HART_MASTER_PRI = 0x80  # Primary master
HART_MASTER_SND = 0x00  # Secondary master

# HART protocol constants
HART_PREAMBLE_BYTE = 0xFF
HART_MAX_DATA_LENGTH = 128
DEFAULT_PREAMBLE_COUNT = 5
DEFAULT_POLL_ADDRESS = 0
DEFAULT_LONG_ADDRESS = b"\x00\x01\x00\x00\x01"


def compute_checksum(frame_bytes: bytes, start_offset: int) -> int:
    """Compute HART checksum: XOR from start_offset to end of frame_bytes.

    The checksum covers from the delimiter byte to the end of data.
    """
    return reduce(xor, frame_bytes[start_offset:], 0)


def pack_hart_ip_header(
    version: int,
    msg_type: int,
    msg_id: int,
    seq_num: int,
    byte_count: int,
    status: int = 0,
) -> bytes:
    """Pack an 8-byte HART-IP header.

    Args:
        version: Protocol version (default 0x01).
        msg_type: HART-IP message type: req/rsp/pub.
        msg_id: Message ID: init/close/keep_alive/tp_pdu/d_pdu/aut_log.
        seq_num: Sequence number (incremented per message).
        byte_count: Length of the HART message that follows.
        status: Status word (0 for requests).

    Returns:
        8-byte header.
    """
    return struct.pack(
        "!B B B B H H", version, msg_type, msg_id, status, seq_num, byte_count
    )


def unpack_hart_ip_header(data: bytes) -> dict:
    """Unpack an 8-byte HART-IP header.

    Args:
        data: 8 bytes of HART-IP header.

    Returns:
        Dict with keys: version, msg_type, msg_id, status, seq_num, byte_count.
    """
    if len(data) < HART_IP_HEADER_LEN:
        raise ValueError(f"HART-IP header too short: {len(data)} bytes, need 8")

    version, msg_type, msg_id, status, seq_num, byte_count = struct.unpack(
        "!B B B B H H", data[:HART_IP_HEADER_LEN]
    )
    return {
        "version": version,
        "msg_type": msg_type,
        "msg_id": msg_id,
        "status": status,
        "seq_num": seq_num,
        "byte_count": byte_count,
    }


def pack_TP_payload(
    command: int,
    rsp_code: int = 0x00,
    dev_status: int = 0x00,
    data: bytes = b"",
    is_short_addr: bool = False,
    poll_address: int = DEFAULT_POLL_ADDRESS,
    long_address: bytes = DEFAULT_LONG_ADDRESS,
    is_master: bool = True,
) -> bytes:
    """Build a complete HART message frame (for TP-DLL payload).

    Frame structure:
      [Delimiter] [Address x 1 or 5] [Command] [ByteCount] [Data] [Checksum]

    For master requests, ByteCount = len(data).
    For slave responses, ByteCount would include 2 status bytes, but this function
    is used for building requests.

    Args:
        command: HART command number (0-255).
        rsp_code: Communication or response code
        dev_status: Device status
        data: Command-specific data bytes.
        is_short_addr: True for 1-byte polling address, False for 5-byte unique address.
        poll_address: 1-byte short address.
        long_address: 5-byte long address.
        is_master: True for master request (delimiter 0x82), False for slave (0x86).

    Returns:
        Complete HART message as bytes.
    """
    # Build frame up to the checksum (everything except preamble)
    byte_count = len(data)
    if byte_count > HART_MAX_DATA_LENGTH:
        raise ValueError(f"Data length {byte_count} exceeds max {HART_MAX_DATA_LENGTH}")

    # Assemble frame body (not include the checksum)
    if is_master:
        if is_short_addr:
            delimiter = HART_DELIMITER_MASTER_SHORT
            tp_pdu = bytes([delimiter]) + bytes([poll_address]) + bytes([command, byte_count]) + data
        else:
            delimiter = HART_DELIMITER_MASTER_LONG
            tp_pdu = bytes([delimiter]) + long_address + bytes([command, byte_count]) + data
    else:
        byte_count += 2  # plus device_status and response_code
        if is_short_addr:
            delimiter = HART_DELIMITER_SLAVE_SHORT
            tp_pdu = bytes([delimiter]) + bytes([poll_address]) + bytes([command, byte_count]) + bytes([rsp_code, dev_status]) + data
        else:
            delimiter = HART_DELIMITER_SLAVE_LONG
            tp_pdu = bytes([delimiter]) + long_address + bytes([command, byte_count]) + bytes([rsp_code, dev_status]) + data

    # Checksum covers everything from delimiter to end of data
    checksum = compute_checksum(tp_pdu, 0)

    # Full frame
    return tp_pdu + bytes([checksum])


def unpack_TP_payload(hart_msg_bytes: bytes) -> dict:
    """Unpack a HART TP slave response message.

    Args:
        hart_msg_bytes: Raw HART TP message bytes.

    Returns:
        Dict with keys: delimiter, address, command, byte_count, response_code, device_status,
        data, checksum, checksum_valid.
    """
    if len(hart_msg_bytes) < 7:  # Minimum: delim(1) + addr(1/5) + cmd(1) + bc(1) + stat(2) + chk(1) = 11 min
        raise ValueError(f"HART response too short: {len(hart_msg_bytes)} bytes")

    offset = 0
    delimiter = hart_msg_bytes[offset]
    offset += 1

    # Verify delimiter indicates a slave response
    if delimiter not in (HART_DELIMITER_SLAVE_LONG, HART_DELIMITER_SLAVE_SHORT):
        raise ValueError(f"Unexpected delimiter byte: 0x{delimiter:02X}")

    # Read address (5 bytes for long address, 1 for short)
    if delimiter & 0x80:  # Long address
        address = hart_msg_bytes[offset : offset + 5]
        offset += 5
    else:
        address = hart_msg_bytes[offset : offset + 1]
        offset += 1

    command = hart_msg_bytes[offset]
    offset += 1
    byte_count = hart_msg_bytes[offset]
    offset += 1

    # Status bytes (2 bytes, only in responses)
    if offset + 2 > len(hart_msg_bytes):
        raise ValueError("HART response truncated: missing status bytes")
    rsp_code = hart_msg_bytes[offset]
    dev_status = hart_msg_bytes[offset + 1]
    offset += 2

    # Data: byte_count - 2 (excluding the 2 status bytes)
    data_len = byte_count - 2
    if data_len > 0:
        data = hart_msg_bytes[offset : offset + data_len]
        offset += data_len
    else:
        data = b""

    # Checksum
    if offset >= len(hart_msg_bytes):
        raise ValueError("HART response truncated: missing checksum")
    received_checksum = hart_msg_bytes[offset]

    # Calculate checksum (from delimiter to end of data)
    body_bytes = hart_msg_bytes[:offset]
    computed_checksum = compute_checksum(body_bytes, 0)
    # Only XOR up to (but not including) the checksum byte

    return {
        "delimiter": delimiter,
        "address": address,
        "command": command,
        "byte_count": byte_count,
        "response_code": rsp_code,
        "device_status": dev_status,
        "data": data,
        "checksum": received_checksum,
        "checksum_valid": computed_checksum == received_checksum,
    }


def build_hart_ip_request(
    command: int,
    data: bytes = b"",
    is_short_addr: bool = False,
    poll_address: int = DEFAULT_POLL_ADDRESS,
    long_address: bytes = DEFAULT_LONG_ADDRESS,
    seq_num: int = 0,
    msg_id: int = HART_IP_MSG_ID_TP_PDU,
) -> bytes:
    """Build a complete HART-IP request packet (header + TP-DLL PDU).

    This is the primary function for constructing a request to send to a HART-IP device.

    Args:
        command: HART command number.
        data: HART command-specific data.
        is_short_addr: True for 1-byte polling address, False for 5-byte unique address.
        poll_address: 1-byte short address.
        long_address: 5-byte long address.
        seq_num: Sequence number.
        msg_id: HART-IP message ID.

    Returns:
        Complete HART-IP packet ready to send via UDP/TCP.
    """
    tp_pdu = pack_TP_payload(command, 0, 0, data, is_short_addr, poll_address, long_address, is_master=True)
    header = pack_hart_ip_header(HART_IP_DEFAULT_VERSION, HART_IP_MSG_TYPE_REQ, msg_id,
                                  seq_num, len(tp_pdu) + HART_IP_HEADER_LEN, 0)
    return header + tp_pdu


def parse_hart_ip_response(packet: bytes) -> dict:
    """Parse a complete HART-IP response packet into a dict.

    Args:
        packet: Raw bytes received from HART-IP device.

    Returns:
        Dict with keys: header (dict), payload (dict).
        PDU is None if the HART-IP header indicates an error or non-data message.
    """
    if len(packet) < HART_IP_HEADER_LEN:
        raise ValueError(f"Packet too short for HART-IP header: {len(packet)} bytes")

    header = unpack_hart_ip_header(packet[:HART_IP_HEADER_LEN])
    payload = packet[HART_IP_HEADER_LEN:]

    PDU_bc = header["byte_count"] - HART_IP_HEADER_LEN
    if PDU_bc > len(payload):
        raise ValueError(
            f"HART-IP payload byte_count {PDU_bc} exceeds payload length {len(payload)}"
        )

    payload = payload[:PDU_bc]  # discard extra bytes beyond declared length

    if header["msg_type"] in (HART_IP_MSG_TYPE_RSP,) and header["msg_id"] in (HART_IP_MSG_ID_TP_PDU,):
        PDU = unpack_TP_payload(payload)
    else:
        PDU = None

    return {"header": header, "payload": PDU}
