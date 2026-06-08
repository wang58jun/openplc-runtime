"""Tests for HART-IP Master configuration model."""

import os
import sys
import tempfile
import json

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "..", "..")
)  # shared/

from plugin_config_decode.hart_master_config_model import (
    HartMasterConfig,
    HartDeviceConfigModel,
    HartIoPointConfig,
    IECAddress,
    parse_iec_address,
    HART_DATA_TYPES,
)


class TestIECAddress:
    def test_parse_bool_input(self):
        addr = parse_iec_address("%IX0.3")
        assert addr.area == "I"
        assert addr.size == "X"
        assert addr.byte == 0
        assert addr.bit == 3
        assert addr.index_bits == 3
        assert addr.width_bits == 1

    def test_parse_byte_input(self):
        addr = parse_iec_address("%IB10")
        assert addr.area == "I"
        assert addr.size == "B"
        assert addr.byte == 10
        assert addr.index_bytes == 10
        assert addr.width_bits == 8

    def test_parse_int_input(self):
        addr = parse_iec_address("%IW5")
        assert addr.area == "I"
        assert addr.size == "W"
        assert addr.index_bytes == 10  # byte*2
        assert addr.width_bits == 16

    def test_parse_dint_output(self):
        addr = parse_iec_address("%QD100")
        assert addr.area == "Q"
        assert addr.size == "D"
        assert addr.index_bytes == 400  # byte*4
        assert addr.width_bits == 32

    def test_parse_lint_memory(self):
        addr = parse_iec_address("%ML10")
        assert addr.area == "M"
        assert addr.size == "L"
        assert addr.index_bytes == 80  # byte*8
        assert addr.width_bits == 64

    def test_parse_invalid(self):
        try:
            parse_iec_address("invalid")
            assert False, "Should have raised ValueError"
        except ValueError:
            pass


class TestHartIoPointConfig:
    def test_from_dict_minimal(self):
        point = HartIoPointConfig.from_dict(
            {"hart_command": 1, "iec_location": "%ID100"}
        )
        assert point.hart_command == 1
        assert point.direction == "read"
        assert point.response_data_type == "float32"
        assert point.response_offset == 1
        assert point.response_data_length == 4
        assert point.cycle_time_ms == 1000

    def test_from_dict_full(self):
        point = HartIoPointConfig.from_dict(
            {
                "name": "pv",
                "hart_command": 1,
                "direction": "read",
                "response_offset": 1,
                "response_data_type": "float32",
                "response_data_length": 4,
                "iec_location": "%ID100",
                "length": 1,
                "cycle_time_ms": 500,
            }
        )
        assert point.name == "pv"
        assert point.hart_command == 1
        assert point.direction == "read"
        assert point.response_offset == 1
        assert point.response_data_type == "float32"
        assert point.iec_location.area == "I"
        assert point.iec_location.size == "D"

    def test_validate_invalid_command(self):
        point = HartIoPointConfig(
            name="x",
            hart_command=251,
            direction="read",
            response_offset=0,
            response_data_type="float32",
            response_data_length=4,
            iec_location="%ID0",
            length=1,
        )
        try:
            point.validate("dev1", 0)
            assert False, "Should have raised"
        except ValueError as e:
            assert "0-255" in str(e)

    def test_validate_invalid_direction(self):
        point = HartIoPointConfig(
            name="x",
            hart_command=1,
            direction="bad",
            response_offset=0,
            response_data_type="float32",
            response_data_length=4,
            iec_location="%ID0",
            length=1,
        )
        try:
            point.validate("dev1", 0)
            assert False, "Should have raised"
        except ValueError as e:
            assert "read" in str(e) or "write" in str(e)


class TestHartMasterConfig:
    def _make_config_file(self, data):
        f = tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        )
        json.dump(data, f)
        f.close()
        return f.name

    def test_import_and_validate_valid(self):
        config_data = [
            {
                "name": "dev1",
                "protocol": "HART_IP",
                "config": {
                    "host": "192.168.1.100",
                    "port": 5094,
                    "transport": "udp",
                    "timeout_ms": 2000,
                    "io_points": [
                        {
                            "name": "pv",
                            "hart_command": 1,
                            "direction": "read",
                            "response_offset": 1,
                            "response_data_type": "float32",
                            "response_data_length": 4,
                            "iec_location": "%ID100",
                            "length": 1,
                            "cycle_time_ms": 500,
                        }
                    ],
                },
            }
        ]
        path = self._make_config_file(config_data)
        try:
            cfg = HartMasterConfig()
            cfg.import_config_from_file(path)
            cfg.validate()
            assert len(cfg.devices) == 1
            assert cfg.devices[0].name == "dev1"
            assert cfg.devices[0].port == 5094
            assert len(cfg.devices[0].io_points) == 1
        finally:
            os.unlink(path)

    def test_duplicate_device_names(self):
        config_data = [
            {
                "name": "dev1",
                "protocol": "HART_IP",
                "config": {
                    "host": "192.168.1.1",
                    "port": 5094,
                    "transport": "udp",
                    "io_points": [],
                },
            },
            {
                "name": "dev1",
                "protocol": "HART_IP",
                "config": {
                    "host": "192.168.1.2",
                    "port": 5094,
                    "transport": "udp",
                    "io_points": [],
                },
            },
        ]
        path = self._make_config_file(config_data)
        try:
            cfg = HartMasterConfig()
            cfg.import_config_from_file(path)
            try:
                cfg.validate()
                assert False, "Should have raised"
            except ValueError as e:
                assert "Duplicate device names" in str(e)
        finally:
            os.unlink(path)

    def test_no_devices(self):
        path = self._make_config_file([])
        try:
            cfg = HartMasterConfig()
            cfg.import_config_from_file(path)
            try:
                cfg.validate()
                assert False, "Should have raised"
            except ValueError as e:
                assert "No devices" in str(e) or "required" in str(e)
        finally:
            os.unlink(path)
