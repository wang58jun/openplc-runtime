"""HART-IP Master memory access utilities.

Provides IEC buffer <-> HART response data conversion with the same optimization
pattern as modbus_master_memory.py: conversion outside mutex, buffer access inside mutex.

For READ (HART -> IEC): Pre-convert HART response data to IEC values outside the mutex,
                       then write the converted values under the mutex.

For WRITE (IEC -> HART): Read raw IEC values under the mutex, then convert to HART
                         command data outside the mutex.
"""

import struct
from typing import List, Optional, Tuple

try:
    from .hart_master_types import BufferAccessDetails
except ImportError:
    from hart_master_types import BufferAccessDetails


def get_sba_access_details(iec_addr, is_write_op: bool = False) -> Optional[BufferAccessDetails]:
    """Map IECAddress to SafeBufferAccess method parameters.

    Args:
        iec_addr: IECAddress object (from config model).
        is_write_op: True for write operations (affects buffer direction).

    Returns:
        BufferAccessDetails or None if mapping fails.
    """
    try:
        area = iec_addr.area
        size = iec_addr.size
        is_boolean = size == "X"

        if size == "X":
            buffer_idx = iec_addr.index_bytes
            bit_idx = iec_addr.bit
            element_size_bytes = 1
        elif size == "B":
            buffer_idx = iec_addr.index_bytes
            bit_idx = None
            element_size_bytes = 1
        elif size == "W":
            buffer_idx = iec_addr.index_bytes // 2
            bit_idx = None
            element_size_bytes = 2
        elif size == "D":
            buffer_idx = iec_addr.index_bytes // 4
            bit_idx = None
            element_size_bytes = 4
        elif size == "L":
            buffer_idx = iec_addr.index_bytes // 8
            bit_idx = None
            element_size_bytes = 8
        else:
            print(f"Unsupported IEC size: {size}")
            return None

        if is_boolean:
            if area == "I":
                buffer_type_str = "bool_input"
            elif area == "Q":
                buffer_type_str = "bool_output"
            elif area == "M":
                print("Memory area 'M' not supported for boolean operations")
                return None
            else:
                print(f"Unknown area for boolean: {area}")
                return None
        else:
            if area == "M":
                if size == "B":
                    buffer_type_str = "byte_memory"
                elif size == "W":
                    buffer_type_str = "int_memory"
                elif size == "D":
                    buffer_type_str = "dint_memory"
                elif size == "L":
                    buffer_type_str = "lint_memory"
                else:
                    return None
            elif area == "I":
                if size == "B":
                    buffer_type_str = "byte_input"
                elif size == "W":
                    buffer_type_str = "int_input"
                elif size == "D":
                    buffer_type_str = "dint_input"
                elif size == "L":
                    buffer_type_str = "lint_input"
                else:
                    return None
            elif area == "Q":
                if size == "B":
                    buffer_type_str = "byte_output"
                elif size == "W":
                    buffer_type_str = "int_output"
                elif size == "D":
                    buffer_type_str = "dint_output"
                elif size == "L":
                    buffer_type_str = "lint_output"
                else:
                    return None
            else:
                print(f"Unknown area: {area}")
                return None

        return BufferAccessDetails(
            buffer_type_str=buffer_type_str,
            buffer_idx=buffer_idx,
            bit_idx=bit_idx,
            element_size_bytes=element_size_bytes,
            is_boolean=is_boolean,
        )

    except Exception as e:
        print(f"(FAIL) Error in get_sba_access_details: {e}")
        return None


# ---------------------------------------------------------------------------
# Optimised read-path functions (HART -> IEC)
# ---------------------------------------------------------------------------


def convert_hart_response_to_iec_values(
    hart_response,
    io_point,
) -> Tuple[Optional[List], Optional[BufferAccessDetails]]:
    """Pre-convert HART response data to IEC values before acquiring the mutex.

    Extracts data from the HART response at the configured offset, then interprets
    the bytes according to response_data_type.

    Args:
        hart_response: HART application layer 'byte_count + response code + device status + data'.
        io_point: HartIOPointConfig object with response_offset, response_data_type, etc.

    Returns:
        Tuple of (converted_values, buffer_details) or (None, None) if failed.
        converted_values is list of (buffer_idx, bit_idx_or_none, value).
    """
    try:
        details = get_sba_access_details(io_point.iec_location, is_write_op=True)
        if not details:
            print(f"(FAIL) Failed to get SBA access details for {io_point.iec_location}")
            return None, None

        raw_data = hart_response[3:]
        if not raw_data:
            return None, None

        offset = io_point.response_offset
        data_type = io_point.response_data_type
        data_len = io_point.response_data_length

        if offset + data_len > len(raw_data):
            print(
                f"(FAIL) Response data too short: offset={offset}, "
                f"need={data_len}, available={len(raw_data)}"
            )
            return None, None

        chunk = raw_data[offset : offset + data_len]
        converted_values = []

        base_idx = details.buffer_idx

        if data_type == "float32":
            val = struct.unpack(">I", chunk[:4])[0]  # uint32 bit pattern
            for i in range(io_point.length):
                converted_values.append((base_idx + i, None, val))

        elif data_type == "uint16":
            val = struct.unpack(">H", chunk[:2])[0]
            for i in range(io_point.length):
                converted_values.append((base_idx + i, None, val))

        elif data_type == "uint8":
            for i in range(min(io_point.length, data_len)):
                converted_values.append((base_idx + i, None, chunk[i]))

        elif data_type == "raw_bytes":
            for i in range(min(io_point.length, data_len)):
                converted_values.append((base_idx + i, None, chunk[i]))

        elif data_type == "packed_ascii":
            text = _decode_packed_ascii(chunk)
            for i, ch in enumerate(text[: io_point.length]):
                converted_values.append((base_idx + i, None, ord(ch)))

        else:
            print(f"Unknown data type: {data_type}")
            return None, None

        return converted_values, details

    except Exception as e:
        print(f"(FAIL) Error in convert_hart_response_to_iec_values: {e}")
        return None, None


def _decode_packed_ascii(data: bytes) -> str:
    """Decode HART packed-ASCII (6-bit per character with parity MSB).

    Each byte: MSB = parity, lower 6 bits = character code (0x00-0x3F).
    Characters are mapped: 0-31 = A-Z (minus some), 32-63 = 0-9 and symbols.
    For simplicity, we strip MSB and treat as standard ASCII subset.
    """
    result = []
    for byte in data:
        char_code = byte & 0x3F  # Lower 6 bits
        if 0 <= char_code <= 31:
            # Space through various symbols, or A-Z
            result.append(chr(char_code + 0x40))  # Map to @, A-Z, etc.
        elif 32 <= char_code <= 63:
            if char_code < 48:
                result.append(chr(char_code))  # Space through /
            else:
                result.append(chr(char_code))  # 0-9, :, ;, <, =, >, ?
        else:
            result.append("?")
    return "".join(result)


def write_preconverted_iec_values(
    sba, converted_values: List[Tuple], details: BufferAccessDetails
) -> bool:
    """Write pre-converted IEC values to buffers. Call this UNDER the mutex.

    Same pattern as modbus_master_memory.write_preconverted_iec_values().

    Args:
        sba: SafeBufferAccess instance.
        converted_values: List of (buffer_idx, bit_idx_or_none, value).
        details: BufferAccessDetails.

    Returns:
        True if all writes succeeded.
    """
    try:
        buffer_type = details.buffer_type_str
        is_boolean = details.is_boolean
        all_success = True

        for buffer_idx, bit_idx, value in converted_values:
            if is_boolean:
                if buffer_type == "bool_input":
                    success, msg = sba.write_bool_input(
                        buffer_idx, bit_idx, value, thread_safe=False
                    )
                elif buffer_type == "bool_output":
                    success, msg = sba.write_bool_output(
                        buffer_idx, bit_idx, value, thread_safe=False
                    )
                else:
                    all_success = False
                    continue

                if not success:
                    print(
                        f"(FAIL) Failed to write boolean at buffer {buffer_idx}, "
                        f"bit {bit_idx}: {msg}"
                    )
                    all_success = False
            else:
                if buffer_type == "byte_input":
                    success, msg = sba.write_byte_input(buffer_idx, value, thread_safe=False)
                elif buffer_type == "byte_output":
                    success, msg = sba.write_byte_output(buffer_idx, value, thread_safe=False)
                elif buffer_type == "int_input":
                    success, msg = sba.write_int_input(buffer_idx, value, thread_safe=False)
                elif buffer_type == "int_output":
                    success, msg = sba.write_int_output(buffer_idx, value, thread_safe=False)
                elif buffer_type == "int_memory":
                    success, msg = sba.write_int_memory(buffer_idx, value, thread_safe=False)
                elif buffer_type == "dint_input":
                    success, msg = sba.write_dint_input(buffer_idx, value, thread_safe=False)
                elif buffer_type == "dint_output":
                    success, msg = sba.write_dint_output(buffer_idx, value, thread_safe=False)
                elif buffer_type == "dint_memory":
                    success, msg = sba.write_dint_memory(buffer_idx, value, thread_safe=False)
                elif buffer_type == "lint_input":
                    success, msg = sba.write_lint_input(buffer_idx, value, thread_safe=False)
                elif buffer_type == "lint_output":
                    success, msg = sba.write_lint_output(buffer_idx, value, thread_safe=False)
                elif buffer_type == "lint_memory":
                    success, msg = sba.write_lint_memory(buffer_idx, value, thread_safe=False)
                else:
                    print(f"Unknown buffer type: {buffer_type}")
                    all_success = False
                    continue

                if not success:
                    print(
                        f"(FAIL) Failed to write {buffer_type} at index {buffer_idx}: {msg}"
                    )
                    all_success = False

        return all_success

    except Exception as e:
        print(f"(FAIL) Error in write_preconverted_iec_values: {e}")
        return False


# ---------------------------------------------------------------------------
# Optimised write-path functions (IEC -> HART)
# ---------------------------------------------------------------------------


def read_raw_iec_values(
    sba, iec_addr, length: int
) -> Tuple[Optional[List], Optional[BufferAccessDetails], Optional[str]]:
    """Read raw IEC values from buffers. Call this UNDER the mutex.

    Same pattern as modbus_master_memory.read_raw_iec_values().

    Returns:
        Tuple of (raw_values, buffer_details, iec_size) or (None, None, None).
    """
    try:
        details = get_sba_access_details(iec_addr, is_write_op=False)
        if not details:
            return None, None, None

        buffer_type = details.buffer_type_str
        base_buffer_idx = details.buffer_idx
        base_bit_idx = details.bit_idx
        is_boolean = details.is_boolean
        iec_size = iec_addr.size

        raw_values = []

        for i in range(length):
            if is_boolean:
                if base_bit_idx is not None:
                    current_bit_idx = base_bit_idx + i
                    current_buffer_idx = base_buffer_idx + (current_bit_idx // 8)
                    actual_bit_idx = current_bit_idx % 8
                else:
                    current_buffer_idx = base_buffer_idx
                    actual_bit_idx = i

                if buffer_type == "bool_input":
                    value, msg = sba.read_bool_input(
                        current_buffer_idx, actual_bit_idx, thread_safe=False
                    )
                elif buffer_type == "bool_output":
                    value, msg = sba.read_bool_output(
                        current_buffer_idx, actual_bit_idx, thread_safe=False
                    )
                else:
                    return None, None, None

                if msg != "Success":
                    return None, None, None

                raw_values.append(value)
            else:
                current_buffer_idx = base_buffer_idx + i

                if buffer_type == "byte_input":
                    value, msg = sba.read_byte_input(current_buffer_idx, thread_safe=False)
                elif buffer_type == "byte_output":
                    value, msg = sba.read_byte_output(current_buffer_idx, thread_safe=False)
                elif buffer_type == "int_input":
                    value, msg = sba.read_int_input(current_buffer_idx, thread_safe=False)
                elif buffer_type == "int_output":
                    value, msg = sba.read_int_output(current_buffer_idx, thread_safe=False)
                elif buffer_type == "int_memory":
                    value, msg = sba.read_int_memory(current_buffer_idx, thread_safe=False)
                elif buffer_type == "dint_input":
                    value, msg = sba.read_dint_input(current_buffer_idx, thread_safe=False)
                elif buffer_type == "dint_output":
                    value, msg = sba.read_dint_output(current_buffer_idx, thread_safe=False)
                elif buffer_type == "dint_memory":
                    value, msg = sba.read_dint_memory(current_buffer_idx, thread_safe=False)
                elif buffer_type == "lint_input":
                    value, msg = sba.read_lint_input(current_buffer_idx, thread_safe=False)
                elif buffer_type == "lint_output":
                    value, msg = sba.read_lint_output(current_buffer_idx, thread_safe=False)
                elif buffer_type == "lint_memory":
                    value, msg = sba.read_lint_memory(current_buffer_idx, thread_safe=False)
                else:
                    return None, None, None

                if msg != "Success":
                    return None, None, None

                raw_values.append(value)

        return raw_values, details, iec_size

    except Exception as e:
        print(f"(FAIL) Error in read_raw_iec_values: {e}")
        return None, None, None


def convert_iec_to_hart_command_data(
    raw_values: List,
    details: BufferAccessDetails,
    iec_size: str,
    data_type: str,
) -> Optional[bytes]:
    """Convert raw IEC values to HART command data bytes for write operations.

    Call this AFTER releasing the mutex.

    Args:
        raw_values: List of raw IEC values from read_raw_iec_values().
        details: BufferAccessDetails.
        iec_size: IEC size string ('B', 'W', 'D', 'L').
        data_type: Target HART data type ("float32", "uint16", "uint8").

    Returns:
        Bytes ready for HART command data, or None if conversion fails.
    """
    try:
        if data_type == "float32":
            # raw_values[0] is a uint32 bit pattern; pack as big-endian float
            val = int(raw_values[0]) & 0xFFFFFFFF
            return struct.pack(">I", val)  # 4 bytes, big-endian uint32 bits

        elif data_type == "uint16":
            val = int(raw_values[0]) & 0xFFFF
            return struct.pack(">H", val)

        elif data_type == "uint8":
            return bytes([int(raw_values[0]) & 0xFF])

        elif data_type == "raw_bytes":
            return bytes([int(v) & 0xFF for v in raw_values])

        else:
            print(f"Unsupported write data type: {data_type}")
            return None

    except Exception as e:
        print(f"(FAIL) Error in convert_iec_to_hart_command_data: {e}")
        return None
