"""HART-IP connection management with UDP/TCP support and retry logic."""

import socket
import time
from typing import Optional

try:
    from .hart_master_protocol import (
        HART_IP_DEFAULT_PORT,
        HART_IP_HEADER_LEN,
        HART_IP_MSG_TYPE_REQ,
        HART_IP_MSG_TYPE_RSP,
        HART_IP_MSG_ID_INIT,
        HART_IP_MSG_ID_CLOSE,
        HART_IP_MSG_ID_KEEP_ALIVE,
        HART_IP_MSG_ID_TP_PDU,
        HART_IP_MSG_ID_DIR_PDU,
        HART_IP_MSG_ID_AUDIT_LOG,
        HART_DELIMITER_SLAVE_SHORT,
        pack_hart_ip_header,
        unpack_hart_ip_header,
        pack_TP_payload,
        parse_hart_ip_response,
    )
except ImportError:
    from hart_master_protocol import (
        HART_IP_DEFAULT_PORT,
        HART_IP_HEADER_LEN,
        HART_IP_MSG_TYPE_REQ,
        HART_IP_MSG_TYPE_RSP,
        HART_IP_MSG_ID_INIT,
        HART_IP_MSG_ID_CLOSE,
        HART_IP_MSG_ID_KEEP_ALIVE,
        HART_IP_MSG_ID_TP_PDU,
        HART_IP_MSG_ID_DIR_PDU,
        HART_IP_MSG_ID_AUDIT_LOG,
        HART_DELIMITER_SLAVE_SHORT,
        pack_hart_ip_header,
        unpack_hart_ip_header,
        pack_TP_payload,
        parse_hart_ip_response,
    )


BUF_LEN = 1024


# HART-IP manager status
HIP_MNG_STA_NONE = 0
HIP_MNG_STA_SOCK_CONNECTED = 1
HIP_MNG_STA_SESSION_CONNECTED = 2


def is_socket_connected(sock):
    try:
        sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        return True  # Connection correct
    except socket.error:
        return False  # Connection was closed


class HartConnectionManager:
    """
    Manages HART-IP device connections (UDP or TCP)

    """

    def __init__(
        self,
        transport: str = "udp",
        host: str = "127.0.0.1",
        port: int = HART_IP_DEFAULT_PORT,
        timeout_ms: int = 5000,
    ):
        self.transport = transport.lower()
        if self.transport == "udp":
            self.hip_ver = 0x01
        else:
            self.hip_ver = 0x02
        self.host = host
        self.port = port
        self.svr_addr = (host, port)
        self.long_address = bytearray(5)

        # Retry configuration
        self.timeout_seconds = timeout_ms / 1000
        self.retry_num = 3

        # Connection state
        self.sock: Optional[socket.socket] = None
        self.status = HIP_MNG_STA_NONE
        self.seq_num = 0

    def port_open(self) -> bool:
        """
        Client IP socket connection
        :return:
            True - IP port was connected correctly
            False - Opened or connection fail
        """
        # noinspection PyBroadException
        try:
            if self.transport == "udp":
                self.sock = socket.socket(family=socket.AF_INET, type=socket.SOCK_DGRAM)
            else:
                self.sock = socket.socket(family=socket.AF_INET, type=socket.SOCK_STREAM)
                self.sock.connect(self.svr_addr)
            self.sock.settimeout(self.timeout_seconds)  # setup time-out in receiving
            self.status = HIP_MNG_STA_SOCK_CONNECTED
            ret = True
        except:
            self.sock = None
            self.status = HIP_MNG_STA_NONE
            ret = False
            print(f"\nFailed to connect {self.svr_addr}. Please check the port.\n")
        return ret

    def port_close(self):
        """Close the connection and clean up resources gracefully."""
        conn_info = f"{self.host}:{self.port}"
        try:
            if self.status >= HIP_MNG_STA_SESSION_CONNECTED:
                xmt_pdu = b""
                self._hip_xmt_rcv(HART_IP_MSG_ID_CLOSE, xmt_pdu)
            if self.sock is not None:
                self.sock.close()
            self.sock = None
            self.status = HIP_MNG_STA_NONE
            print(f"Disconnected from HART-IP device at {conn_info}")
        except Exception as e:
            print(f"(FAIL) Error disconnecting from {conn_info}: {e}")
            self.sock = None
            self.status = HIP_MNG_STA_NONE

    def __del__(self):
        self.port_close()

    def is_healthy(self) -> bool:
        """Check if connection is active and healthy."""
        return (
            self.sock is not None
            and is_socket_connected(self.sock)
            and self.status != HIP_MNG_STA_NONE
        )

    def _hip_xmt_rcv(self, msg_id, xmt_pdu):
        """
        Send hip payload out and pending for receiving
        :param msg_id: HART-IP header message ID
        :return:
            Received data or None
        """
        if self.sock is None or not is_socket_connected(self.sock):
            if self.sock is not None:
                self.sock.close()
            self.sock = None
            self.status = HIP_MNG_STA_NONE
            print("HART-IP socket is not connected!")
            return None

        wt_buf = pack_hart_ip_header(
                    self.hip_ver,
                    HART_IP_MSG_TYPE_REQ,
                    msg_id,
                    self.seq_num,
                    len(xmt_pdu) + HART_IP_HEADER_LEN,
                    0)
        wt_buf += xmt_pdu

        hip_rcv = None
        n = self.retry_num
        while hip_rcv is None and n > 0:
            # Start to transmitting
            if self.transport == "udp":  # UDP
                l = self.sock.sendto(wt_buf, self.svr_addr)
            else:  # TCP
                l = self.sock.send(wt_buf)
            if l > 0:
                # Pending on receiving
                try:
                    if self.transport == "udp":  # UDP
                        rd_buf, _ = self.sock.recvfrom(BUF_LEN)  # read data
                    else:  # TCP
                        rd_buf = self.sock.recv(BUF_LEN)
                    if rd_buf:
                        # bytes received
                        l = len(rd_buf)
                        if l >= HART_IP_HEADER_LEN and l >= (rd_buf[6] * 256 + rd_buf[7]):
                            header = unpack_hart_ip_header(rd_buf)
                            if header["msg_type"] == HART_IP_MSG_TYPE_RSP and header["msg_id"] == msg_id and header["seq_num"] == self.seq_num:
                                hip_rcv = rd_buf  # will return current received data
                                self.seq_num = (self.seq_num + 1) & 0xFFFF  # rolling sequence number
                                if header["msg_id"] == HART_IP_MSG_ID_INIT:
                                    if header["status"] == 0x09:  # Security not initialized
                                        print("Hip server security not initialized, will close")
                                        break
                                    self.status = HIP_MNG_STA_SESSION_CONNECTED
                                    if self.hip_ver != header["version"]:
                                        self.hip_ver = header["version"]  # Update the HIP revision
                                elif header["msg_id"] == HART_IP_MSG_ID_CLOSE:
                                    self.status = HIP_MNG_STA_SOCK_CONNECTED
                                break
                except socket.timeout:
                    print("Socket receiving timeout occurred!")
            n -= 1
            if n < 2 and wt_buf[2] == HART_IP_MSG_ID_INIT and self.hip_ver > 1:
                self.hip_ver = wt_buf[0] = 0x01  # Retry HIP revision 1
        return hip_rcv

    def _tp_xmt_rcv(self, xmt_pdu) -> dict:
        """
        Send TP-DLL payload out and pending for receiving
        :return:
            Received TP frame or None
        """
        rcv_pdu = None
        # Transmitting & receiving
        hip_rcv = self._hip_xmt_rcv(HART_IP_MSG_ID_TP_PDU, xmt_pdu)
        if hip_rcv is not None:
            # Parsing receiving
            rsp_rst = parse_hart_ip_response(hip_rcv)
            rcv_pdu = rsp_rst["payload"]
            if rcv_pdu is not None:
                # TP PDU response received
                if not rcv_pdu["checksum_valid"]:
                    print("TP-PDU Check byte error")
                elif rcv_pdu["response_code"] & 0x80:
                    print("TP-PDU Communication error")
        return rcv_pdu


    def tp_poll_device(self, poll_addr) -> bool:
        """
        Polling slave device at address x
        :return:
            True - device was found in the specific polling address
            False - no device found
        """
        time.sleep(0.2)  # Pending for Rx thread ready
        xmt_pdu = b'\x01\x00\x09\x27\xC0'  # Keep alive: 10min
        rcv_data = self._hip_xmt_rcv(HART_IP_MSG_ID_INIT, xmt_pdu)  # Session initial
        if rcv_data is not None:
            xmt_pdu = pack_TP_payload(
                        command = 0,
                        data = b"",
                        is_short_addr = True,
                        poll_address = poll_addr,
                        is_master = True
                        )
            # Send & receive in TP_DLL mode
            rcv_pdu = self._tp_xmt_rcv(xmt_pdu)
            if rcv_pdu is not None and rcv_pdu["checksum_valid"]:
                if rcv_pdu["delimiter"] in (HART_DELIMITER_SLAVE_SHORT,) and (rcv_pdu["address"][0] & 0x3f) == poll_addr and rcv_pdu["byte_count"] >= 14:
                    # Correct response with data
                    self.long_address = rcv_pdu["data"][1:2] + rcv_pdu["data"][9:12]
                    return True
        return False

    def tp_snd_rcv_cmd(self, cmd, data):
        """
        Send a specific command, and return the response
        :param cmd: 1 byte command number
        :param data: application layer payload, the first byte is the byte count
        :return: respond TP APL payload (byte_count + data) from device, or None for error
        """
        xmt_pdu = pack_TP_payload(
                    command = cmd,
                    data = data,
                    is_short_addr = False,
                    long_address = self.long_address,
                    is_master = True
                    )

        rcv_pdu = self._tp_xmt_rcv(xmt_pdu)  # send and receive
        if rcv_pdu is None:
            return None
        if rcv_pdu["command"] != cmd:
            return None
        rsp_data = bytes([rcv_pdu["byte_count"], rcv_pdu["response_code"],
                          rcv_pdu["device_status"]]) + rcv_pdu["data"]
        return rsp_data
