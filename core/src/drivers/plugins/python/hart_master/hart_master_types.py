"""HART Master plugin type definitions."""

from dataclasses import dataclass
from typing import Optional


@dataclass
class BufferAccessDetails:
    """Details for SafeBufferAccess operations."""

    buffer_type_str: str
    buffer_idx: int
    bit_idx: Optional[int]
    element_size_bytes: int
    is_boolean: bool
