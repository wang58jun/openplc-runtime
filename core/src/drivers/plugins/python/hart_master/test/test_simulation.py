"""End-to-end test for HART-IP protocol simulation.

Starts the simulator as a subprocess, sends HART-IP requests, and validates responses.
"""

import os
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from hart_master_protocol import (
    HART_IP_DEFAULT_VERSION,
    HART_IP_HEADER_LEN,
    HART_IP_MSG_ID_TP_PDU,
    HART_IP_MSG_TYPE_REQ,
    HART_IP_MSG_TYPE_RSP,
    DEFAULT_POLL_ADDRESS,
    DEFAULT_LONG_ADDRESS,
    build_hart_ip_request,
    pack_hart_ip_header,
    pack_TP_payload,
    parse_hart_ip_response,
    unpack_hart_ip_header,
    unpack_TP_payload,
)

SIM_HOST = "127.0.0.1"
SIM_PORT = 45094  # Non-default to avoid conflicts


def start_simulator():
    """Start the HART simulator as a background subprocess."""
    sim_path = os.path.join(os.path.dirname(__file__), "hart_simulator.py")
    proc = subprocess.Popen(
        [sys.executable, sim_path, "--host", SIM_HOST, "--port", str(SIM_PORT)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    time.sleep(0.5)  # Let it start
    return proc


def send_request(sock, command, data=b"", seq_num=1):
    """Send a HART-IP request and return the parsed response."""
    request = build_hart_ip_request(
        command=command,
        data=data,
        long_address=DEFAULT_LONG_ADDRESS,
        seq_num=seq_num,
    )
    sock.sendto(request, (SIM_HOST, SIM_PORT))
    response_data, _ = sock.recvfrom(4096)
    return parse_hart_ip_response(response_data)


def test_header_roundtrip():
    """Test HART-IP header pack/unpack."""
    print("\n--- Test: HART-IP Header Roundtrip ---")
    header = pack_hart_ip_header(
        version=1, msg_type=0, msg_id=3, seq_num=42, byte_count=30, status=0
    )
    assert len(header) == HART_IP_HEADER_LEN, f"Header length {len(header)} != 8"
    parsed = unpack_hart_ip_header(header)
    assert parsed["version"] == 1
    assert parsed["msg_type"] == 0
    assert parsed["msg_id"] == 3
    assert parsed["seq_num"] == 42
    assert parsed["byte_count"] == 30
    assert parsed["status"] == 0
    print("(PASS) Header pack/unpack roundtrip OK")


def test_tp_payload_roundtrip():
    """Test TP-DLL payload pack/unpack for responses."""
    print("\n--- Test: TP-DLL Payload Roundtrip ---")
    test_data = bytes([0x20, 0x41, 0xC4, 0x00, 0x00])  # Float32: 24.5
    payload = pack_TP_payload(
        command=1,
        rsp_code=0,
        dev_status=0,
        data=test_data,
        is_short_addr=False,
        long_address=DEFAULT_LONG_ADDRESS,
        is_master=False,
    )
    parsed = unpack_TP_payload(payload)
    assert parsed["command"] == 1
    assert parsed["response_code"] == 0
    assert parsed["device_status"] == 0
    assert parsed["data"] == test_data
    assert parsed["checksum_valid"], "Checksum should be valid"
    print(f"(PASS) TP-PDU roundtrip OK (command={parsed['command']}, checksum_valid={parsed['checksum_valid']})")


def test_build_request():
    """Test build_hart_ip_request produces valid packet."""
    print("\n--- Test: build_hart_ip_request ---")
    request = build_hart_ip_request(command=0, seq_num=1)
    assert len(request) >= HART_IP_HEADER_LEN + 8  # header + min TP-PDU (no data)
    header = unpack_hart_ip_header(request[:HART_IP_HEADER_LEN])
    assert header["msg_type"] == HART_IP_MSG_TYPE_REQ
    assert header["msg_id"] == HART_IP_MSG_ID_TP_PDU
    assert header["byte_count"] == len(request)
    print(f"(PASS) Request packet OK ({len(request)} bytes)")


def test_parse_response():
    """Test parse_hart_ip_response with a well-formed response packet."""
    print("\n--- Test: parse_hart_ip_response ---")
    # Build a complete response packet
    rsp_data = bytes([0x20, 0x41, 0xC4, 0x00, 0x00])
    rsp_pdu = pack_TP_payload(
        command=1, rsp_code=0, dev_status=0, data=rsp_data,
        long_address=DEFAULT_LONG_ADDRESS, is_master=False,
    )
    rsp_header = pack_hart_ip_header(
        version=1, msg_type=HART_IP_MSG_TYPE_RSP,
        msg_id=HART_IP_MSG_ID_TP_PDU, seq_num=1,
        byte_count=len(rsp_pdu) + HART_IP_HEADER_LEN, status=0,
    )
    packet = rsp_header + rsp_pdu
    result = parse_hart_ip_response(packet)
    assert result["header"]["msg_type"] == HART_IP_MSG_TYPE_RSP
    assert result["payload"] is not None
    assert result["payload"]["command"] == 1
    assert result["payload"]["data"] == rsp_data
    print(f"(PASS) Response parsing OK (command={result['payload']['command']})")


class TestResult:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.errors = []

    def check(self, name, condition, detail=""):
        if condition:
            self.passed += 1
            print(f"  (PASS) {name}")
        else:
            self.failed += 1
            msg = f"  (FAIL) {name}: {detail}"
            print(msg)
            self.errors.append(msg)

    def summary(self):
        print(f"\n{'='*50}")
        print(f"Results: {self.passed} passed, {self.failed} failed")
        if self.errors:
            print("Failures:")
            for e in self.errors:
                print(f"  - {e}")
        return self.failed == 0


def run_simulation_tests():
    """Run simulation tests against a live simulator process."""
    r = TestResult()

    print("\n" + "="*50)
    print("Starting HART-IP Simulator Tests")
    print("="*50)

    # Start simulator
    proc = start_simulator()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3.0)  # Increased from 2.0 to handle slow startup
    sock.bind(("127.0.0.1", 0))  # Ephemeral port

    try:
        # Test sequence number echo
        print("\n--- Test: Sequence Number Echo ---")
        response = send_request(sock, command=0, seq_num=42)
        r.check(
            "Sequence number echoed correctly",
            response["header"]["seq_num"] == 42,
            f"expected 42, got {response['header']['seq_num']}"
        )

        # Test message type is response
        r.check(
            "Response message type is RSP",
            response["header"]["msg_type"] == HART_IP_MSG_TYPE_RSP,
            f"expected {HART_IP_MSG_TYPE_RSP}, got {response['header']['msg_type']}"
        )

        # Test Command 0: Read Unique Identifier
        print("\n--- Test: Command 0 (Read Unique Identifier) ---")
        response = send_request(sock, command=0)
        payload = response["payload"]
        r.check("Command 0 payload is not None", payload is not None)
        if payload:
            r.check("Command 0 response command", payload["command"] == 0)
            r.check("Command 0 checksum valid", payload["checksum_valid"])
            r.check(
                "Command 0 has data", len(payload["data"]) >= 10,
                f"data length={len(payload['data'])}"
            )
            if len(payload["data"]) >= 10:
                r.check(
                    "Command 0 expanded device type = 0xFE",
                    payload["data"][0] == 0xFE,
                    f"got 0x{payload['data'][0]:02X}"
                )
                r.check(
                    "Command 0 protocol revision = 5/7",
                    payload["data"][4] in (5, 7),
                    f"got {payload['data'][4]}"
                )

        # Test Command 1: Read Primary Variable
        print("\n--- Test: Command 1 (Read Primary Variable) ---")
        response = send_request(sock, command=1)
        payload = response["payload"]
        r.check("Command 1 payload is not None", payload is not None)
        if payload:
            r.check("Command 1 response command", payload["command"] == 1)
            r.check("Command 1 checksum valid", payload["checksum_valid"])
            r.check("Command 1 has 5 bytes data", len(payload["data"]) == 5,
                    f"got {len(payload['data'])} bytes")
            if len(payload["data"]) >= 5:
                units = payload["data"][0]
                r.check("Command 1 units code = 32 (degC)", units == 32,
                        f"got {units}")
                # Verify float32 value is 24.5 (0x41C40000)
                float_bytes = payload["data"][1:5]
                val = struct.unpack(">f", float_bytes)[0]
                r.check("Command 1 PV value = 24.5", abs(val - 24.5) < 0.01,
                        f"got {val}")

        # Test Command 2: Read Loop Current
        print("\n--- Test: Command 2 (Read Loop Current and Percent) ---")
        response = send_request(sock, command=2)
        payload = response["payload"]
        r.check("Command 2 payload is not None", payload is not None)
        if payload and len(payload["data"]) >= 8:
            current = struct.unpack(">f", payload["data"][0:4])[0]
            percent = struct.unpack(">f", payload["data"][4:8])[0]
            r.check("Command 2 current = 10.0 mA", abs(current - 10.0) < 0.01,
                    f"got {current}")
            r.check("Command 2 percent = 40.0%", abs(percent - 40.0) < 0.01,
                    f"got {percent}")

        # Test Command 3: Read Dynamic Variables
        print("\n--- Test: Command 3 (Read Dynamic Variables) ---")
        response = send_request(sock, command=3)
        payload = response["payload"]
        r.check("Command 3 payload is not None", payload is not None)
        if payload:
            r.check("Command 3 checksum valid", payload["checksum_valid"])
            r.check("Command 3 has 24 bytes data", len(payload["data"]) == 24,
                    f"got {len(payload['data'])} bytes")

        # Test Unknown Command (should get error response)
        print("\n--- Test: Unknown Command (99) ---")
        response = send_request(sock, command=99)
        payload = response["payload"]
        r.check("Unknown command still gets response", payload is not None)
        if payload:
            r.check("Unknown command echoed back", payload["command"] == 99)
            r.check(
                "Unknown command gets error response code (0x40)",
                payload["response_code"] == 0x40,
                f"got 0x{payload['response_code']:02X}"
            )

        # Test multiple sequential requests (sequence number tracking)
        print("\n--- Test: Sequential Requests ---")
        for i in range(3):
            response = send_request(sock, command=0, seq_num=100 + i)
            r.check(
                f"Seq request {i+1} seq_num={100+i} echoed",
                response["header"]["seq_num"] == 100 + i,
                f"got {response['header']['seq_num']}"
            )

    except socket.timeout:
        r.check("Socket timeout", False, "Simulator did not respond in time")
    except Exception as e:
        r.check("Unexpected error", False, str(e))
    finally:
        sock.close()
        proc.terminate()
        proc.wait(timeout=5)

    return r.summary()


def main():
    print("HART-IP Protocol & Simulation Test Suite")
    print("=" * 50)

    # Unit tests (no simulator needed)
    try:
        test_header_roundtrip()
    except Exception as e:
        print(f"(FAIL) Header roundtrip: {e}")

    try:
        test_tp_payload_roundtrip()
    except Exception as e:
        print(f"(FAIL) TP-PDU roundtrip: {e}")

    try:
        test_build_request()
    except Exception as e:
        print(f"(FAIL) build_hart_ip_request: {e}")

    try:
        test_parse_response()
    except Exception as e:
        print(f"(FAIL) parse_hart_ip_response: {e}")

    # Integration tests (requires simulator)
    success = run_simulation_tests()

    if success:
        print("\nAll simulation tests PASSED.")
        return 0
    else:
        print("\nSome simulation tests FAILED.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
