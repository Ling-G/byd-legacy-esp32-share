M = 0xFFFFFFFF


def tea(v0, v1, k, rounds=4, delta=0x9E3779B9):
    s = 0
    for _ in range(rounds):
        s = (s + delta) & M
        x = ((((v1 << 4) & M) + k[0]) & M) ^ ((v1 + s) & M) ^ ((((v1 >> 5)) + k[1]) & M)
        v0 = (v0 + x) & M
        y = ((((v0 << 4) & M) + k[2]) & M) ^ ((v0 + s) & M) ^ ((((v0 >> 5)) + k[3]) & M)
        v1 = (v1 + y) & M
    return v0, v1


def be(b):
    return int.from_bytes(b, "big")


def transform(inp, seed):
    k = [int.from_bytes(seed[i * 4:i * 4 + 4], "little") for i in range(4)]
    b = list(inp)
    v0, v1 = tea((~be(b[0:4])) & M, (~be(b[4:8])) & M, k)
    a0, a1 = be(b[8:12]), be(b[12:16])
    w0, w1 = tea((v0 ^ a0) & M, (v1 ^ a1) & M, k)
    out = bytearray(16)
    out[0:4] = v0.to_bytes(4, "big")
    out[4:8] = v1.to_bytes(4, "big")
    out[8:12] = w0.to_bytes(4, "big")
    out[12:16] = w1.to_bytes(4, "big")
    return bytes(out)


def crc8(buf):
    c = 0
    for x in buf:
        c ^= x
        for _ in range(8):
            c = ((c << 1) ^ 0x07) & 0xFF if c & 0x80 else (c << 1) & 0xFF
    return c


if __name__ == "__main__":
    pwd = bytes.fromhex("00112233445566778899AABBCCDD")
    frame = bytearray(20)
    frame[0], frame[1], frame[2] = 0x5B, 0xB5, 0xE2
    frame[3:17] = pwd
    frame[17] = crc8(frame[:16])
    frame[18], frame[19] = 0xF5, 0xFA
    block = bytes(frame[2:18])
    seed = bytes.fromhex("55555555444444444444444433333333")
    print("block", block.hex())
    print("calc ", transform(block, seed).hex())
    print("obs  ", "c37130a9988d7a0d86b4940dc360cb9f")