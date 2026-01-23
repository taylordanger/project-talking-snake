# Minimal shim for 'rich' to help editors resolve imports.
from .console import Console
from .panel import Panel
from .text import Text
__all__ = ["Console", "Panel", "Text"]
