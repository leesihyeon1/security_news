"""Run Windows OCR on one image from stdin in a bounded subprocess."""

import asyncio
import sys

from winrt.windows.globalization import Language
from winrt.windows.graphics.imaging import BitmapAlphaMode, BitmapDecoder, BitmapPixelFormat
from winrt.windows.media.ocr import OcrEngine
from winrt.windows.storage.streams import DataWriter, InMemoryRandomAccessStream


async def recognize(data):
    engine = (OcrEngine.try_create_from_language(Language("en-US"))
              or OcrEngine.try_create_from_user_profile_languages())
    if engine is None:
        raise RuntimeError("Windows OCR language unavailable")
    stream = InMemoryRandomAccessStream()
    writer = DataWriter(stream)
    writer.write_bytes(data)
    await writer.store_async()
    writer.detach_stream()
    stream.seek(0)
    decoder = await BitmapDecoder.create_async(stream)
    if max(decoder.pixel_width, decoder.pixel_height) > OcrEngine.max_image_dimension:
        return ""
    bitmap = await decoder.get_software_bitmap_async(BitmapPixelFormat.BGRA8, BitmapAlphaMode.PREMULTIPLIED)
    result = await engine.recognize_async(bitmap)
    return "\n".join(line.text for line in result.lines)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    print(asyncio.run(recognize(sys.stdin.buffer.read())))
