"""HART-IP Master configuration model."""

import json
import re
from typing import Any, Dict, List, Optional

try:
    from .plugin_config_contact import PluginConfigContract
except ImportError:
    from plugin_config_contact import PluginConfigContract


# HART-IP valid data types for IO points
HART_DATA_TYPES = {"float32", "uint16", "uint8", "packed_ascii", "raw_bytes"}
VALID_DIRECTIONS = {"read", "write"}
VALID_TRANSPORTS = {"udp", "tcp"}

ADDR_RE = re.compile(r"^%([IQM])([XBWDL])(\d+)(?:\.(\d+))?$", re.IGNORECASE)


class IECAddress:
    """Parsed IEC 61131-3 address."""

    def __init__(self, area: str, size: str, byte: int, bit: Optional[int] = None):
        self.area = area.upper()
        self.size = size.upper()
        self.byte = byte
        self.bit = bit

        if self.size == "X":
            if bit is None or not (0 <= bit <= 7):
                raise ValueError(f"Bit must be 0-7 for X-type address, got {bit}")
            self.index_bits = byte * 8 + bit
            self.index_bytes = byte
            self.width_bits = 1
        elif self.size == "B":
            self.index_bits = None
            self.index_bytes = byte
            self.width_bits = 8
        elif self.size == "W":
            self.index_bits = None
            self.index_bytes = byte * 2
            self.width_bits = 16
        elif self.size == "D":
            self.index_bits = None
            self.index_bytes = byte * 4
            self.width_bits = 32
        elif self.size == "L":
            self.index_bits = None
            self.index_bytes = byte * 8
            self.width_bits = 64
        else:
            raise ValueError(f"Unsupported size: {self.size}")

    def __repr__(self) -> str:
        base = f"%{self.area}{self.size}{self.byte}"
        if self.bit is not None:
            base += f".{self.bit}"
        return base


def parse_iec_address(s: str) -> IECAddress:
    """Parse an IEC 61131-3 address string like '%ID100' or '%IX0.3'."""
    m = ADDR_RE.match(s.strip())
    if not m:
        raise ValueError(f"Invalid IEC address: {s!r}")
    area, size, n1, n2 = m.groups()
    return IECAddress(area=area, size=size, byte=int(n1), bit=int(n2) if n2 else None)


class HartIoPointConfig:
    """Configuration for a single HART I/O point."""

    def __init__(
        self,
        name: str = "",
        hart_command: int = 0,
        direction: str = "read",
        response_offset: int = 0,
        response_data_type: str = "float32",
        response_data_length: int = 4,
        iec_location: str = "",
        length: int = 1,
        cycle_time_ms: int = 1000,
    ):
        self.name = name
        self.hart_command = hart_command
        self.direction = direction
        self.response_offset = response_offset
        self.response_data_type = response_data_type
        self.response_data_length = response_data_length
        self.iec_location: IECAddress = parse_iec_address(iec_location) if iec_location else None
        self.length = length
        self.cycle_time_ms = cycle_time_ms

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HartIoPointConfig":
        required = ["hart_command", "iec_location"]
        for key in required:
            if key not in data:
                raise ValueError(f"Missing required field '{key}' in IO point config")

        return cls(
            name=data.get("name", ""),
            hart_command=data["hart_command"],
            direction=data.get("direction", "read"),
            response_offset=data.get("response_offset", 0),
            response_data_type=data.get("response_data_type", "float32"),
            response_data_length=data.get("response_data_length", 4),
            iec_location=data["iec_location"],
            length=data.get("length", 1),
            cycle_time_ms=data.get("cycle_time_ms", 1000),
        )

    def validate(self, device_name: str, index: int) -> None:
        if not isinstance(self.hart_command, int) or not (0 <= self.hart_command <= 255):
            raise ValueError(
                f"HART command must be 0-255 for device '{device_name}', point {index}"
            )
        if self.direction not in VALID_DIRECTIONS:
            raise ValueError(
                f"Direction must be 'read' or 'write' for device '{device_name}', "
                f"point {index}, got '{self.direction}'"
            )
        if self.response_data_type not in HART_DATA_TYPES:
            raise ValueError(
                f"Invalid data type '{self.response_data_type}' for device "
                f"'{device_name}', point {index}"
            )
        if not isinstance(self.response_offset, int) or self.response_offset < 0:
            raise ValueError(
                f"response_offset must be non-negative for device "
                f"'{device_name}', point {index}, got {self.response_offset}"
            )
        if not isinstance(self.response_data_length, int) or self.response_data_length <= 0:
            raise ValueError(
                f"response_data_length must be positive for device "
                f"'{device_name}', point {index}"
            )
        if not isinstance(self.cycle_time_ms, int) or self.cycle_time_ms <= 0:
            raise ValueError(
                f"cycle_time_ms must be positive for device '{device_name}', point {index}"
            )


class HartDeviceConfigModel:
    """Configuration for a single HART-IP device."""

    def __init__(self):
        self.name: str = "UNDEFINED"
        self.protocol: str = "HART_IP"
        self.host: str = "127.0.0.1"
        self.port: int = 5094
        self.transport: str = "udp"
        self.timeout_ms: int = 1000
        self.long_address: Dict[str, int] = {
            "extended_device_type_code": 0,
            "device_id": 0,
        }
        self.io_points: List[HartIoPointConfig] = []

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HartDeviceConfigModel":
        device = cls()
        device.name = data.get("name", "UNDEFINED")
        device.protocol = data.get("protocol", "HART_IP")

        config = data.get("config", {})
        device.host = config.get("host", "127.0.0.1")
        device.port = config.get("port", 5094)
        device.transport = config.get("transport", "udp")
        device.timeout_ms = config.get("timeout_ms", 1000)

        addr_cfg = config.get("long_address", {})
        device.long_address = {
            "extended_device_type_code": addr_cfg.get("extended_device_type_code", 0),
            "device_id": addr_cfg.get("device_id", 0),
        }

        io_points_data = config.get("io_points", [])
        for point in io_points_data:
            device.io_points.append(HartIoPointConfig.from_dict(point))

        return device

    def validate(self) -> None:
        if self.name == "UNDEFINED":
            raise ValueError("Device name is undefined.")
        if self.protocol != "HART_IP":
            raise ValueError(
                f"Invalid protocol: {self.protocol}. Expected 'HART_IP' for device {self.name}."
            )
        if self.transport not in VALID_TRANSPORTS:
            raise ValueError(
                f"Invalid transport '{self.transport}' for device '{self.name}'. "
                f"Must be 'udp' or 'tcp'."
            )
        if not isinstance(self.port, int) or not (1 <= self.port <= 65535):
            raise ValueError(f"Port must be 1-65535 for device '{self.name}', got {self.port}")

        for key in ("extended_device_type_code", "device_id"):
            val = self.long_address.get(key, 0)
            if not isinstance(val, int) or val < 0:
                raise ValueError(
                    f"long_address.{key} must be a non-negative integer for device "
                    f"'{self.name}'"
                )

        for i, point in enumerate(self.io_points):
            point.validate(self.name, i)


class HartMasterConfig(PluginConfigContract):
    """HART-IP Master configuration model."""

    def __init__(self):
        super().__init__()
        self.protocol = "HART_IP"
        self.devices: List[HartDeviceConfigModel] = []

    def import_config_from_file(self, file_path: str):
        with open(file_path, "r") as f:
            raw_config = json.load(f)

        self.devices = []
        for i, device_data in enumerate(raw_config):
            try:
                device = HartDeviceConfigModel.from_dict(device_data)
                self.devices.append(device)
            except Exception as e:
                raise ValueError(f"Failed to parse device config #{i + 1}: {e}")

    def validate(self) -> None:
        if not self.devices:
            raise ValueError("No devices configured. At least one HART-IP device is required.")

        for i, device in enumerate(self.devices):
            try:
                device.validate()
            except Exception as e:
                raise ValueError(f"Device #{i + 1} validation failed: {e}")

        device_names = [d.name for d in self.devices]
        if len(device_names) != len(set(device_names)):
            raise ValueError("Duplicate device names found.")

        host_port_combos = [(d.host, d.port) for d in self.devices]
        if len(host_port_combos) != len(set(host_port_combos)):
            raise ValueError("Duplicate host:port combinations found.")

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(devices={len(self.devices)})"
