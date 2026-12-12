# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""The local metrics server owns its port alone (the page sends its key there)."""
from __future__ import annotations

import socket
from types import SimpleNamespace

import pytest

import metrics_server


def _squatter() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    return sock


def test_no_other_program_can_share_the_port():
    server = metrics_server.MetricsServer(("127.0.0.1", 0), metrics_server.MetricsHandler)
    port = server.server_address[1]
    squat = _squatter()
    try:
        with pytest.raises(OSError):
            squat.bind(("127.0.0.1", port))
    finally:
        squat.close()
        server.server_close()


def test_port_already_shared_is_refused():
    squat = _squatter()
    squat.bind(("127.0.0.1", 0))
    squat.listen()
    try:
        with pytest.raises(OSError):
            metrics_server.MetricsServer(("127.0.0.1", squat.getsockname()[1]), metrics_server.MetricsHandler)
    finally:
        squat.close()


def test_hub_falls_back_to_a_free_port_when_8765_is_taken():
    squat = _squatter()
    try:
        squat.bind(("127.0.0.1", 8765))
        squat.listen()
    except OSError:
        pass  # already held by another program: the same situation
    import host

    api = SimpleNamespace()
    try:
        host._start_hub_metrics(api)
        assert api._metrics_port not in (0, 8765)
        assert isinstance(metrics_server._httpd, metrics_server.MetricsServer)
    finally:
        metrics_server.stop_metrics_server()
        squat.close()
