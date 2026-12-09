"""Loopback HTTP server without the reverse-DNS lookup in ``HTTPServer.server_bind``.

The stdlib calls ``socket.getfqdn(host)`` on bind; on macOS (notably CI runners) resolving 127.0.0.1
that way can block for ~30 s. The name is only used for CGI-style ``SERVER_NAME``, so skip it.
"""

from __future__ import annotations

import socketserver
from http.server import ThreadingHTTPServer


class LocalHTTPServer(ThreadingHTTPServer):
    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name, self.server_port = str(host), int(port)
