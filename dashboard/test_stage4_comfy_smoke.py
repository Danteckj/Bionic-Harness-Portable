"""OFFLINE tests of the fixed graph and PNG validator; no network."""
import struct
import unittest
import zlib

from stage4_comfy_smoke import H, W, RGB, Stop, graph, verify_png


def png(pixel=RGB, width=W):
    def chunk(name, body):
        return struct.pack('>I', len(body)) + name + body + struct.pack('>I', zlib.crc32(name + body))
    raw = (b'\x00' + bytes(pixel) * width) * H
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', width, H, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b''))


class ComfySmokeTests(unittest.TestCase):
    def test_graph_is_only_known_two_builtins(self):
        p = graph('Bionic_Stage4_QA_test', 'fixture')['prompt']
        self.assertEqual([(n['class_type']) for n in p.values()], ['EmptyImage', 'SaveImage'])
        self.assertEqual(p['2']['inputs']['images'], ['1', 0])
        self.assertEqual(p['1']['inputs']['batch_size'], 1)

    def test_png_pass_and_wrong_pixels_fail(self):
        self.assertEqual(verify_png(png())['verified_pixels'], 65536)
        with self.assertRaisesRegex(Stop, 'PIXEL_MISMATCH'):
            verify_png(png((1, 2, 3)))

    def test_wrong_width_truncation_and_crc_fail(self):
        with self.assertRaisesRegex(Stop, 'UNEXPECTED_FORMAT'):
            verify_png(png(width=128))
        with self.assertRaisesRegex(Stop, 'INCOMPLETE'):
            verify_png(png()[:-5])
        x = bytearray(png())
        x[17] ^= 1
        with self.assertRaisesRegex(Stop, 'CRC_MISMATCH'):
            verify_png(bytes(x))


if __name__ == '__main__':
    unittest.main()
