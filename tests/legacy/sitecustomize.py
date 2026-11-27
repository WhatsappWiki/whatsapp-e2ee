"""Load SQLite reference modules for historical subprocess tests."""

from pathlib import Path

import whatsapp_e2ee

__all__ = []

whatsapp_e2ee.__path__.append(str(Path(__file__).parent))
