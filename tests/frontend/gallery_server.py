"""Serve the component gallery: python tests/frontend/gallery_server.py [port]

It only serves static/ and tests/frontend/gallery/, and only on this machine.
"""

from __future__ import annotations

import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GALLERY_PATH = "/tests/frontend/gallery/"
SERVED = ("/static/", GALLERY_PATH)


class GalleryHandler(SimpleHTTPRequestHandler):
    # Fixed types: on Windows the registry can claim that .js is text/plain.
    extensions_map = {
        ".html": "text/html",
        ".js": "text/javascript",
        ".css": "text/css",
        ".woff2": "font/woff2",
        ".png": "image/png",
        "": "application/octet-stream",
    }

    def send_head(self):
        if not self.path.startswith(SERVED) or ".." in self.path:
            self.send_error(404)
            return None
        return super().send_head()

    def end_headers(self):
        # The policy the app is going to send, so the gallery proves the components work under it.
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, *args):
        pass


class GalleryServer(ThreadingHTTPServer):
    request_queue_size = 128  # the default of 5 refuses some of the files a page loads at once


def make_server(port=0):
    return GalleryServer(("127.0.0.1", port), partial(GalleryHandler, directory=str(ROOT)))


if __name__ == "__main__":
    server = make_server(int(sys.argv[1]) if len(sys.argv) > 1 else 0)
    print("Component gallery: http://127.0.0.1:%d%s" % (server.server_port, GALLERY_PATH))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
