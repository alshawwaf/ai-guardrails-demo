"""Writes a screenshot as a PNG with at most 256 colours, which makes it three to five times smaller.

The browser counts the colours, because it can read a PNG and Python alone cannot do that fast.
Colours that fill much of the picture stay exact. Only the soft edges of letters may move a little.
"""

from __future__ import annotations

import base64
import struct
import zlib

# Takes a PNG as Base64. Returns its size, the palette and one byte for each pixel.
_TO_PALETTE = """async (png) => {
  const image = new Image();
  image.src = "data:image/png;base64," + png;
  await image.decode();
  const { width, height } = image;
  const canvas = new OffscreenCanvas(width, height);
  const context = canvas.getContext("2d");
  context.drawImage(image, 0, 0);
  const pixels = new Uint32Array(context.getImageData(0, 0, width, height).data.buffer);

  const counts = new Map();
  for (const pixel of pixels) counts.set(pixel, (counts.get(pixel) || 0) + 1);
  const colours = [...counts].sort((a, b) => b[1] - a[1] || a[0] - b[0]).map(([pixel]) => pixel);
  const far = (a, b) => ((a & 255) - (b & 255)) ** 2 + ((a >> 8 & 255) - (b >> 8 & 255)) ** 2
    + ((a >> 16 & 255) - (b >> 16 & 255)) ** 2;

  // The most frequent colours are the surfaces: they stay exact. The rest of the palette is for
  // colours that are frequent too, and not close to one that is in already.
  let palette = [];
  for (let gap = 0; ; gap += 2) {
    palette = colours.slice(0, 128);
    for (const colour of colours.slice(128)) {
      if (palette.every((chosen) => far(chosen, colour) > gap * gap)) palette.push(colour);
      if (palette.length > 256) break;
    }
    if (palette.length <= 256) break;
  }
  const nearest = new Map();
  for (const colour of colours) {
    let best = 0;
    for (let n = 1; n < palette.length; n += 1) if (far(palette[n], colour) < far(palette[best], colour)) best = n;
    nearest.set(colour, best);
  }
  const indexes = Uint8Array.from(pixels, (pixel) => nearest.get(pixel));
  const reader = new FileReader();
  const text = await new Promise((done) => {
    reader.onload = () => done(reader.result);
    reader.readAsDataURL(new Blob([indexes]));
  });
  return { width, height, palette: palette.flatMap((c) => [c & 255, c >> 8 & 255, c >> 16 & 255]),
    indexes: text.split(",")[1] };
}"""


def _chunk(name, content):
    return struct.pack(">I", len(content)) + name + content + struct.pack(">I", zlib.crc32(name + content))


def encode(width, height, palette, indexes):
    """A PNG file. ``palette`` is red, green, blue for each colour, ``indexes`` a byte for each pixel."""
    rows = b"".join(b"\0" + indexes[start:start + width] for start in range(0, width * height, width))
    return (b"\x89PNG\r\n\x1a\n"
            + _chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 3, 0, 0, 0))
            + _chunk(b"PLTE", bytes(palette))
            + _chunk(b"IDAT", zlib.compress(rows, 9))
            + _chunk(b"IEND", b""))


def shrink(page, png):
    """The same picture, smaller. ``page`` is an empty browser page to work in."""
    found = page.evaluate(_TO_PALETTE, base64.b64encode(png).decode("ascii"))
    return encode(found["width"], found["height"], found["palette"], base64.b64decode(found["indexes"]))
