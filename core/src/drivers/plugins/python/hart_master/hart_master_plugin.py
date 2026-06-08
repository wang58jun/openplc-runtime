"""HART Master plugin entry point for OpenPLC Runtime.

Implements init/start_loop/stop_loop/cleanup lifecycle functions.
Each HART master runs in its own thread with GCD-based polling.
"""

import os
import sys
import threading
import time
import traceback
from typing import List

# Add the parent directory to Python path for shared module access
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# pylint: disable=wrong-import-position
from shared import (
    PluginLogger,
    SafeBufferAccess,
    safe_extract_runtime_args_from_capsule,
)

from shared.plugin_config_decode.hart_master_config_model import HartMasterConfig

# pylint: enable=wrong-import-position

# Import local modules with fallback for standalone execution
try:
    from .hart_master_connection import HartConnectionManager
    from .hart_master_memory import (
        convert_hart_response_to_iec_values,
        convert_iec_to_hart_command_data,
        read_raw_iec_values,
        write_preconverted_iec_values,
    )
except (ImportError, SystemError):
    from hart_master_connection import HartConnectionManager
    from hart_master_memory import (
        convert_hart_response_to_iec_values,
        convert_iec_to_hart_command_data,
        read_raw_iec_values,
        write_preconverted_iec_values,
    )

# Global variables for plugin lifecycle
# pylint: disable=invalid-name
runtime_args = None
hart_config: HartMasterConfig = None
safe_buffer_accessor: SafeBufferAccess = None
logger: PluginLogger = None
device_threads: List[threading.Thread] = []
# pylint: enable=invalid-name


def _gcd(a: int, b: int) -> int:
    while b != 0:
        a, b = b, a % b
    return a


def _calc_gcd_cycle_times(io_points: list) -> int:
    cycle_times = [p.cycle_time_ms for p in io_points if p.cycle_time_ms > 0]
    if not cycle_times:
        return 1000
    result = cycle_times[0]
    for t in cycle_times[1:]:
        result = _gcd(result, t)
    return result


class HartMasterDevice(threading.Thread):
    """Handles a single HART master with its own connection and polling cycle."""

    def __init__(self, device_config, sba: SafeBufferAccess, plugin_logger: PluginLogger):
        super().__init__(daemon=True)
        self.device_config = device_config
        self.sba = sba
        self.logger = plugin_logger
        self._stop_event = threading.Event()

        self.connection_manager = HartConnectionManager(
            transport = device_config.transport,
            host = device_config.host,
            port = device_config.port,
            timeout_ms = device_config.timeout_ms,
        )

        transport_label = device_config.transport.upper()
        self.name = (
            f"HartMaster-{device_config.name}-{transport_label}-"
            f"{device_config.host}:{device_config.port}"
        )

        self.gcd_cycle_time_ms = _calc_gcd_cycle_times(device_config.io_points)
        self.logger.info(
            f"[{self.name}] Calculated GCD cycle time: {self.gcd_cycle_time_ms}ms"
        )

    def run(self):
        self.logger.info(f"[{self.name}] Thread started.")

        io_points = self.device_config.io_points
        gcd_cycle_seconds = self.gcd_cycle_time_ms / 1000.0

        if not io_points:
            self.logger.warn(f"[{self.name}] No I/O points defined. Stopping thread.")
            return

        if not self.connection_manager.port_open():
            self.logger.info(
                f"[{self.name}] Thread stopped because connection was not established."
            )
            return

        if not self.connection_manager.tp_poll_device(poll_addr=0):
            self.logger.info(
                f"[{self.name}] Thread stopped because HART-IP device was not found at polling address 0."
            )
            return

        # Separate read and write points
        read_points = [p for p in io_points if p.direction == "read"]
        write_points = [p for p in io_points if p.direction == "write"]

        cycle_counter = 0

        try:
            while not self._stop_event.is_set():
                cycle_start = time.monotonic()

                if not self.connection_manager.is_healthy():
                    break

                # ---------- READ phase ----------
                read_results = []  # (converted_values, details) tuples

                for point in read_points:
                    if self._stop_event.is_set():
                        break

                    point_multiple = point.cycle_time_ms // self.gcd_cycle_time_ms
                    if (cycle_counter % point_multiple) != 0:
                        continue

                    try:
                        # Send & receive
                        hart_resp = self.connection_manager.tp_snd_rcv_cmd(point.hart_command, b'')
                        if hart_resp is None:
                            self.logger.error(
                                f"[{self.name}] Transport failure for command "
                                f"{point.hart_command}"
                            )
                            self.connection_manager.port_close()
                            break
                        # Check HART status
                        if hart_resp[0] <= 0x02 or hart_resp[1] != 0:
                            self.logger.error(
                                f"[{self.name}] HART communication error for "
                                f"command {point.hart_command}: "
                                f"response code = {hart_resp[1]}"
                            )
                            continue

                        converted, details = convert_hart_response_to_iec_values(
                            hart_resp, point
                        )
                        if converted is not None and details is not None:
                            read_results.append((converted, details))

                    except Exception as e:
                        self.logger.error(
                            f"[{self.name}] Error reading command "
                            f"{point.hart_command}: {e}"
                        )
                        self.connection_manager.port_close()
                        break  # connection dead, stop processing reads

                # Batch write read results under single mutex
                if read_results:
                    lock_ok, lock_msg = self.sba.acquire_mutex()
                    if lock_ok:
                        try:
                            for converted, details in read_results:
                                write_preconverted_iec_values(
                                    self.sba, converted, details
                                )
                        finally:
                            self.sba.release_mutex()
                    else:
                        self.logger.error(
                            f"[{self.name}] Failed to acquire mutex for reads: {lock_msg}"
                        )

                # ---------- WRITE phase ----------
                if not self.connection_manager.is_healthy():
                    break

                write_points_due = []
                for point in write_points:
                    if self._stop_event.is_set():
                        break
                    point_multiple = point.cycle_time_ms // self.gcd_cycle_time_ms
                    if (cycle_counter % point_multiple) == 0:
                        write_points_due.append(point)

                raw_iec_data = []
                if write_points_due:
                    lock_ok, lock_msg = self.sba.acquire_mutex()
                    if lock_ok:
                        try:
                            for point in write_points_due:
                                raw_vals, details, iec_size = read_raw_iec_values(
                                    self.sba, point.iec_location, point.length
                                )
                                if raw_vals is not None:
                                    raw_iec_data.append(
                                        (point, raw_vals, details, iec_size)
                                    )
                        finally:
                            self.sba.release_mutex()
                    else:
                        self.logger.error(
                            f"[{self.name}] Failed to acquire mutex for writes: {lock_msg}"
                        )

                for point, raw_vals, details, iec_size in raw_iec_data:
                    if self._stop_event.is_set():
                        break
                    try:
                        data = convert_iec_to_hart_command_data(
                            raw_vals, details, iec_size,
                            point.response_data_type,
                        )
                        if data is not None:
                            response = self.connection_manager.tp_snd_rcv_cmd(
                                point.hart_command, data=data
                            )
                            if response is None:
                                self.logger.error(
                                    f"[{self.name}] Transport failure writing command "
                                    f"{point.hart_command}"
                                )
                                self.connection_manager.port_close()
                                break
                    except Exception as e:
                        self.logger.error(
                            f"[{self.name}] Error writing command "
                            f"{point.hart_command}: {e}"
                        )
                        self.connection_manager.port_close()
                        break

                # ---------- CYCLE TIMING ----------
                elapsed = time.monotonic() - cycle_start
                sleep_duration = max(0, gcd_cycle_seconds - elapsed)
                if sleep_duration > 0:
                    sleep_inc = 0.1
                    remaining = sleep_duration
                    while remaining > 0 and not self._stop_event.is_set():
                        time.sleep(min(sleep_inc, remaining))
                        remaining -= sleep_inc

                cycle_counter += 1

        except Exception as e:
            self.logger.error(f"[{self.name}] Unexpected error in thread: {e}")
            traceback.print_exc()
        finally:
            self.connection_manager.port_close()
            self.logger.info(f"[{self.name}] Thread finished.")

    def stop(self):
        self.logger.info(f"[{self.name}] Stop signal received.")
        self._stop_event.set()


# ---------------------------------------------------------------------------
# Plugin lifecycle functions (called by C runtime via CPython)
# ---------------------------------------------------------------------------


def init(args_capsule):
    """Initialize the HART-IP Master plugin. Called once when plugin is loaded."""
    global runtime_args, logger

    logger = PluginLogger("HART_MASTER", None)
    logger.info("Initializing HART-IP Master plugin...")

    try:
        runtime_args, error_msg = safe_extract_runtime_args_from_capsule(args_capsule)
        if not runtime_args:
            logger.error(f"Failed to extract runtime args: {error_msg}")
            return False

        logger = PluginLogger("HART_MASTER", runtime_args)
        logger.info("Runtime arguments extracted successfully")
        return True

    except Exception as e:
        logger.error(f"Error during initialization: {e}")
        traceback.print_exc()
        return False


def start_loop():
    """Start polling threads for all configured HART-IP devices."""
    global device_threads, hart_config, safe_buffer_accessor, logger

    logger.info("Starting HART-IP Master main loop...")

    try:
        if not runtime_args:
            logger.error("Plugin not properly initialized")
            return False

        safe_buffer_accessor = SafeBufferAccess(runtime_args)
        if not safe_buffer_accessor.is_valid:
            logger.error(
                f"Failed to create SafeBufferAccess: {safe_buffer_accessor.error_msg}"
            )
            return False

        config_path, config_error = safe_buffer_accessor.get_config_path()
        if not config_path:
            logger.error(f"Failed to get config path: {config_error}")
            return False

        logger.info(f"Loading configuration from: {config_path}")

        hart_config = HartMasterConfig()
        hart_config.import_config_from_file(config_path)
        hart_config.validate()

        logger.info(
            f"Configuration loaded: {len(hart_config.devices)} device(s)"
        )

        for device_cfg in hart_config.devices:
            try:
                thread = HartMasterDevice(
                    device_cfg, safe_buffer_accessor, logger
                )
                thread.start()
                device_threads.append(thread)
                logger.info(
                    f"Started thread for device: {device_cfg.name} "
                    f"({device_cfg.host}:{device_cfg.port})"
                )
            except Exception as e:
                logger.error(
                    f"Failed to start thread for device {device_cfg.name}: {e}"
                )

        if device_threads:
            logger.info(f"Started {len(device_threads)} device thread(s)")
            return True
        else:
            logger.error("No device threads started")
            return False

    except Exception as e:
        logger.error(f"Error starting main loop: {e}")
        traceback.print_exc()
        return False


def stop_loop():
    """Stop all device threads."""
    global device_threads, logger

    logger.info("Stopping HART-IP Master main loop...")

    try:
        if not device_threads:
            logger.info("No threads to stop")
            return True

        for thread in device_threads:
            try:
                if hasattr(thread, "stop"):
                    thread.stop()
                else:
                    logger.warn(f"Thread {thread.name} has no stop method")
            except Exception as e:
                logger.error(f"Error stopping thread {thread.name}: {e}")

        timeout_per_thread = 5.0
        for thread in device_threads:
            try:
                thread.join(timeout=timeout_per_thread)
                if thread.is_alive():
                    logger.warn(
                        f"Thread {thread.name} did not stop within timeout"
                    )
                else:
                    logger.info(f"Thread {thread.name} stopped")
            except Exception as e:
                logger.error(f"Error joining thread {thread.name}: {e}")

        logger.info("Main loop stopped")
        return True

    except Exception as e:
        logger.error(f"Error stopping main loop: {e}")
        traceback.print_exc()
        return False


def cleanup():
    """Clean up resources before plugin unload."""
    global runtime_args, hart_config, safe_buffer_accessor
    global device_threads, logger

    logger.info("Cleaning up HART-IP Master plugin...")

    try:
        stop_loop()
        device_threads.clear()
        runtime_args = None
        hart_config = None
        safe_buffer_accessor = None
        logger.info("Cleanup completed")
        return True
    except Exception as e:
        logger.error(f"Error during cleanup: {e}")
        traceback.print_exc()
        return False


if __name__ == "__main__":
    print("HART-IP Master Plugin - Test Mode")
    print("Designed to be loaded by the OpenPLC runtime.")
    try:
        _ = HartMasterConfig()
        print("(PASS) Configuration model can be instantiated")
    except Exception as e:
        print(f"(FAIL) Error: {e}")
