# Usage: python fuzz/seeds/generate.py fuzz/seeds/wire_parse
# Writes valid wire messages built directly from the spec §5 layout (independent of the encoder).
import sys, os
out = sys.argv[1]
def key(t, n, fill): return bytes([t]) + bytes([fill]) * n
u32 = lambda v: v.to_bytes(4, "big")
normal = b"\x01\x02" + key(1, 32, 0x11) + key(2, 1184, 0x22) + b"\x33" * 1088 + u32(5) + u32(256) + b"\x44" * 272
prekey = (b"\x01\x01" + key(3, 32, 0xa1) + key(4, 1952, 0xa2) + key(1, 32, 0xa3) + u32(1) + u32(2)
          + key(1, 32, 0xa4) + b"\xa5" * 1088 + key(1, 32, 0x20) + key(2, 1184, 0x21) + u32(0) + u32(0) + b"\x55" * 528)
assert len(normal) == 2588 and len(prekey) == 4376 + 528
open(os.path.join(out, "normal.bin"), "wb").write(normal)
open(os.path.join(out, "prekey.bin"), "wb").write(prekey)
