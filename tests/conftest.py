"""The default test suite cannot open network connections."""

import os
import socket
from pathlib import Path

import pytest
import whatsapp_e2ee

_reference = str(Path(__file__).with_name("legacy"))
whatsapp_e2ee.__path__.append(_reference)
os.environ["PYTHONPATH"] = os.pathsep.join(filter(None, (_reference, os.environ.get("PYTHONPATH"))))


@pytest.fixture(autouse=True)
def offline_network_boundary(monkeypatch):
    def blocked(*args, **kwargs):
        pytest.fail("Offline tests must use an injected transport, not a socket connection")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
