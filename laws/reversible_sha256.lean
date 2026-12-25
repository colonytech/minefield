import glean.speak
open glean

/-! closed-world reversible SHA-256 compression round and message schedule step for minefield.
    directly realizes verified_reversible_miner (proofs/lean/mining_spec.lean):
    sha256_round executes one exact SHA-256 round with zero scratch and zero erasure,
    and compiler-generated sha256_round_back unwinds all 64 rounds back to the initial IV bit-for-bit. -/

world minefield_sha256 closed where
  registers
    s[k < 8] : u32
    w[k < 64] : u32
  fns
    rotr32(x, r) = (((x & 4294967295) >> r) | ((x << (32 - r)) & 4294967295)) & 4294967295
    cap_s0(x) = rotr32(x, 2) ^ rotr32(x, 13) ^ rotr32(x, 22)
    cap_s1(x) = rotr32(x, 6) ^ rotr32(x, 11) ^ rotr32(x, 25)
    low_s0(x) = rotr32(x, 7) ^ rotr32(x, 18) ^ ((x & 4294967295) >> 3)
    low_s1(x) = rotr32(x, 17) ^ rotr32(x, 19) ^ ((x & 4294967295) >> 10)
    ch32(e, f, g) = ((e & f) ^ ((~e) & g)) & 4294967295
    maj32(a, b, c) = ((a & b) ^ (a & c) ^ (b & c)) & 4294967295

/-- reversible SHA-256 message schedule expansion for word i in [16, 63] -/
law sha256_expand_word(i, w16, w15, w7, w2) of minefield_sha256 {
  w[i] += w16 + low_s0(w15) + w7 + low_s1(w2)
}

/-- exact reversible SHA-256 compression round with zero scratch wires -/
law sha256_round(kr, wr) of minefield_sha256 {
  s[7] += cap_s1(s[4]) + ch32(s[4], s[5], s[6]) + kr + wr
  s[3] += s[7]
  s[7] += cap_s0(s[0]) + maj32(s[0], s[1], s[2])
  s[7] <-> s[6]
  s[6] <-> s[5]
  s[5] <-> s[4]
  s[4] <-> s[3]
  s[3] <-> s[2]
  s[2] <-> s[1]
  s[1] <-> s[0]
}

def main : IO Unit := speak "" minefield_sha256 [sha256_expand_word.c, sha256_round.c]
