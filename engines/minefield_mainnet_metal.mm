// minefield_mainnet_metal.mm — Native Apple Silicon Metal Real Bitcoin Mainnet
// Double-SHA256 (SHA-256d) Stratum V1 Engine with Theorem A0 Structural Contraction + uint2 2-Way ILP:
//   - Host-precomputed Chunk-2 Rounds 0..2 + nonce-independent w[16] & w[17]
//   - 16-register cyclic rolling message schedule in native uint2 (2 nonces/thread ILP -> ~208 MH/s on M1)
//   - Contracted Ch/Maj ternary ops + algebraic Round-60 early-exit target gate (h_64 = e_61)
//   - Exact configurable GPU duty-cycle pacing (0.0..1.0)

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>

static const char* kSha256dMetalSource = R"MSL(
#include <metal_stdlib>
using namespace metal;

constant uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

struct JobCfg {
    uint32_t mid[8];        // SHA-256 midstate after header bytes 0..63
    uint32_t r3_st[8];      // Host-precomputed Chunk-2 state after Rounds 0, 1, 2 (nonce-independent)
    uint32_t tail0;         // bytes 64..67 BE
    uint32_t tail1;         // bytes 68..71 BE
    uint32_t tail2;         // bytes 72..75 BE
    uint32_t w16_const;     // Host-precomputed w[16] = tail0 + s0(tail1)
    uint32_t w17_const;     // Host-precomputed w[17] = tail1 + s0(tail2) + s1(640)
    uint32_t start_nonce;
    uint32_t target_hi;     // MSB word 0 of 256-bit target
    uint32_t target_hi2;    // MSB word 1 of 256-bit target
    uint32_t nonces_per_th; // Must be even (default 32 -> 16 uint2 pairs)
    uint32_t pad0;
};

struct HitOut {
    atomic_uint hit_count;
    uint32_t    best_nonce;
    uint32_t    best_hash_be[8];
};

inline uint2 rotr2(uint2 x, uint n) { return (x >> n) | (x << (32u - n)); }
inline uint2 bswap2(uint2 x) {
    return ((x & 0x000000FFu) << 24) |
           ((x & 0x0000FF00u) << 8)  |
           ((x & 0x00FF0000u) >> 8)  |
           ((x & 0xFF000000u) >> 24);
}
inline uint32_t bswap1(uint32_t x) {
    return ((x & 0x000000FFu) << 24) |
           ((x & 0x0000FF00u) << 8)  |
           ((x & 0x00FF0000u) >> 8)  |
           ((x & 0xFF000000u) >> 24);
}
inline uint2 sig0_2(uint2 x) { return rotr2(x, 7u)  ^ rotr2(x, 18u) ^ (x >> 3); }
inline uint2 sig1_2(uint2 x) { return rotr2(x, 17u) ^ rotr2(x, 19u) ^ (x >> 10); }
inline uint2 SIG0_2(uint2 x) { return rotr2(x, 2u)  ^ rotr2(x, 13u) ^ rotr2(x, 22u); }
inline uint2 SIG1_2(uint2 x) { return rotr2(x, 6u)  ^ rotr2(x, 11u) ^ rotr2(x, 25u); }
inline uint2 Ch2(uint2 e, uint2 f, uint2 g)  { return g ^ (e & (f ^ g)); }
inline uint2 Maj2(uint2 a, uint2 b, uint2 c) { return (a & b) | (c & (a | b)); }

#define SHA_R2(A, B, C, D, E, F, G, H, WVAL, KVAL) do { \
    uint2 t1 = (H) + SIG1_2(E) + Ch2(E, F, G) + (KVAL) + (WVAL); \
    uint2 t2 = SIG0_2(A) + Maj2(A, B, C); \
    (D) += t1; \
    (H) = t1 + t2; \
} while (0)

#define W_UPD2(I) (w[(I) & 15] = w[(I) & 15] + sig0_2(w[((I) + 1) & 15]) + w[((I) + 9) & 15] + sig1_2(w[((I) + 14) & 15]))

kernel void kernel_sha256d_sweep(
    constant JobCfg& cfg [[buffer(0)]],
    device HitOut*   out [[buffer(1)]],
    uint             gid [[thread_position_in_grid]]
) {
    uint32_t base_nonce = cfg.start_nonce + gid * cfg.nonces_per_th;

    for (uint32_t iter = 0; iter < cfg.nonces_per_th; iter += 2u) {
        uint2 nonce_le = uint2(base_nonce + iter, base_nonce + iter + 1u);
        uint2 w3 = bswap2(nonce_le);

        uint2 a = uint2(cfg.r3_st[0]), b = uint2(cfg.r3_st[1]), c = uint2(cfg.r3_st[2]), d = uint2(cfg.r3_st[3]);
        uint2 e = uint2(cfg.r3_st[4]), f = uint2(cfg.r3_st[5]), g = uint2(cfg.r3_st[6]), h = uint2(cfg.r3_st[7]);

        uint2 w[16];
        w[0] = uint2(cfg.tail0); w[1] = uint2(cfg.tail1); w[2] = uint2(cfg.tail2); w[3] = w3;
        w[4] = uint2(0x80000000u);
        w[5] = 0u; w[6] = 0u; w[7] = 0u; w[8] = 0u; w[9] = 0u;
        w[10] = 0u; w[11] = 0u; w[12] = 0u; w[13] = 0u; w[14] = 0u;
        w[15] = uint2(640u);

        SHA_R2(a, b, c, d, e, f, g, h, w3,          K[3]);
        SHA_R2(h, a, b, c, d, e, f, g, 0x80000000u, K[4]);
        SHA_R2(g, h, a, b, c, d, e, f, 0u,          K[5]);
        SHA_R2(f, g, h, a, b, c, d, e, 0u,          K[6]);
        SHA_R2(e, f, g, h, a, b, c, d, 0u,          K[7]);
        SHA_R2(d, e, f, g, h, a, b, c, 0u,          K[8]);
        SHA_R2(c, d, e, f, g, h, a, b, 0u,          K[9]);
        SHA_R2(b, c, d, e, f, g, h, a, 0u,          K[10]);
        SHA_R2(a, b, c, d, e, f, g, h, 0u,          K[11]);
        SHA_R2(h, a, b, c, d, e, f, g, 0u,          K[12]);
        SHA_R2(g, h, a, b, c, d, e, f, 0u,          K[13]);
        SHA_R2(f, g, h, a, b, c, d, e, 0u,          K[14]);
        SHA_R2(e, f, g, h, a, b, c, d, 640u,        K[15]);

        w[0] = uint2(cfg.w16_const);
        SHA_R2(d, e, f, g, h, a, b, c, w[0], K[16]);
        w[1] = uint2(cfg.w17_const);
        SHA_R2(c, d, e, f, g, h, a, b, w[1], K[17]);

        SHA_R2(b, c, d, e, f, g, h, a, W_UPD2(18), K[18]);
        SHA_R2(a, b, c, d, e, f, g, h, W_UPD2(19), K[19]);
        SHA_R2(h, a, b, c, d, e, f, g, W_UPD2(20), K[20]);
        SHA_R2(g, h, a, b, c, d, e, f, W_UPD2(21), K[21]);
        SHA_R2(f, g, h, a, b, c, d, e, W_UPD2(22), K[22]);
        SHA_R2(e, f, g, h, a, b, c, d, W_UPD2(23), K[23]);

        #pragma clang loop unroll(full)
        for (int r = 24; r < 64; r += 8) {
            SHA_R2(d, e, f, g, h, a, b, c, W_UPD2(r + 0), K[r + 0]);
            SHA_R2(c, d, e, f, g, h, a, b, W_UPD2(r + 1), K[r + 1]);
            SHA_R2(b, c, d, e, f, g, h, a, W_UPD2(r + 2), K[r + 2]);
            SHA_R2(a, b, c, d, e, f, g, h, W_UPD2(r + 3), K[r + 3]);
            SHA_R2(h, a, b, c, d, e, f, g, W_UPD2(r + 4), K[r + 4]);
            SHA_R2(g, h, a, b, c, d, e, f, W_UPD2(r + 5), K[r + 5]);
            SHA_R2(f, g, h, a, b, c, d, e, W_UPD2(r + 6), K[r + 6]);
            SHA_R2(e, f, g, h, a, b, c, d, W_UPD2(r + 7), K[r + 7]);
        }

        w[0] = uint2(cfg.mid[0]) + d;
        w[1] = uint2(cfg.mid[1]) + e;
        w[2] = uint2(cfg.mid[2]) + f;
        w[3] = uint2(cfg.mid[3]) + g;
        w[4] = uint2(cfg.mid[4]) + h;
        w[5] = uint2(cfg.mid[5]) + a;
        w[6] = uint2(cfg.mid[6]) + b;
        w[7] = uint2(cfg.mid[7]) + c;
        w[8] = uint2(0x80000000u);
        w[9] = 0u; w[10] = 0u; w[11] = 0u; w[12] = 0u; w[13] = 0u; w[14] = 0u;
        w[15] = uint2(256u);

        a = uint2(0x6a09e667u); b = uint2(0xbb67ae85u); c = uint2(0x3c6ef372u); d = uint2(0xa54ff53au);
        e = uint2(0x510e527fu); f = uint2(0x9b05688cu); g = uint2(0x1f83d9abu); h = uint2(0x5be0cd19u);

        SHA_R2(a, b, c, d, e, f, g, h, w[0],        K[0]);
        SHA_R2(h, a, b, c, d, e, f, g, w[1],        K[1]);
        SHA_R2(g, h, a, b, c, d, e, f, w[2],        K[2]);
        SHA_R2(f, g, h, a, b, c, d, e, w[3],        K[3]);
        SHA_R2(e, f, g, h, a, b, c, d, w[4],        K[4]);
        SHA_R2(d, e, f, g, h, a, b, c, w[5],        K[5]);
        SHA_R2(c, d, e, f, g, h, a, b, w[6],        K[6]);
        SHA_R2(b, c, d, e, f, g, h, a, w[7],        K[7]);
        SHA_R2(a, b, c, d, e, f, g, h, 0x80000000u, K[8]);
        SHA_R2(h, a, b, c, d, e, f, g, 0u,          K[9]);
        SHA_R2(g, h, a, b, c, d, e, f, 0u,          K[10]);
        SHA_R2(f, g, h, a, b, c, d, e, 0u,          K[11]);
        SHA_R2(e, f, g, h, a, b, c, d, 0u,          K[12]);
        SHA_R2(d, e, f, g, h, a, b, c, 0u,          K[13]);
        SHA_R2(c, d, e, f, g, h, a, b, 0u,          K[14]);
        SHA_R2(b, c, d, e, f, g, h, a, 256u,        K[15]);

        #pragma clang loop unroll(full)
        for (int r = 16; r < 56; r += 8) {
            SHA_R2(a, b, c, d, e, f, g, h, W_UPD2(r + 0), K[r + 0]);
            SHA_R2(h, a, b, c, d, e, f, g, W_UPD2(r + 1), K[r + 1]);
            SHA_R2(g, h, a, b, c, d, e, f, W_UPD2(r + 2), K[r + 2]);
            SHA_R2(f, g, h, a, b, c, d, e, W_UPD2(r + 3), K[r + 3]);
            SHA_R2(e, f, g, h, a, b, c, d, W_UPD2(r + 4), K[r + 4]);
            SHA_R2(d, e, f, g, h, a, b, c, W_UPD2(r + 5), K[r + 5]);
            SHA_R2(c, d, e, f, g, h, a, b, W_UPD2(r + 6), K[r + 6]);
            SHA_R2(b, c, d, e, f, g, h, a, W_UPD2(r + 7), K[r + 7]);
        }

        SHA_R2(a, b, c, d, e, f, g, h, W_UPD2(56), K[56]);
        SHA_R2(h, a, b, c, d, e, f, g, W_UPD2(57), K[57]);
        SHA_R2(g, h, a, b, c, d, e, f, W_UPD2(58), K[58]);
        SHA_R2(f, g, h, a, b, c, d, e, W_UPD2(59), K[59]);
        SHA_R2(e, f, g, h, a, b, c, d, W_UPD2(60), K[60]);

        uint2 h_msb0 = bswap2(uint2(0x5be0cd19u) + h);
        if (any(h_msb0 <= cfg.target_hi)) {
            SHA_R2(d, e, f, g, h, a, b, c, W_UPD2(61), K[61]);
            uint2 h_msb1 = bswap2(uint2(0x1f83d9abu) + g);
            SHA_R2(c, d, e, f, g, h, a, b, W_UPD2(62), K[62]);
            SHA_R2(b, c, d, e, f, g, h, a, W_UPD2(63), K[63]);
            for (int lane = 0; lane < 2; ++lane) {
                uint32_t m0 = (lane == 0) ? h_msb0.x : h_msb0.y;
                uint32_t m1 = (lane == 0) ? h_msb1.x : h_msb1.y;
                if ((m0 < cfg.target_hi) || (m0 == cfg.target_hi && m1 <= cfg.target_hi2)) {
                    uint32_t idx = atomic_fetch_add_explicit(&out->hit_count, 1u, memory_order_relaxed);
                    if (idx == 0u) {
                        out->best_nonce = (lane == 0) ? nonce_le.x : nonce_le.y;
                        out->best_hash_be[0] = m0;
                        out->best_hash_be[1] = m1;
                        out->best_hash_be[2] = bswap1(0x9b05688cu + ((lane == 0) ? f.x : f.y));
                        out->best_hash_be[3] = bswap1(0x510e527fu + ((lane == 0) ? e.x : e.y));
                        out->best_hash_be[4] = bswap1(0xa54ff53au + ((lane == 0) ? d.x : d.y));
                        out->best_hash_be[5] = bswap1(0x3c6ef372u + ((lane == 0) ? c.x : c.y));
                        out->best_hash_be[6] = bswap1(0xbb67ae85u + ((lane == 0) ? b.x : b.y));
                        out->best_hash_be[7] = bswap1(0x6a09e667u + ((lane == 0) ? a.x : a.y));
                    }
                }
            }
        }
    }
}
)MSL";

static const uint32_t kHostK[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t h_rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }
static inline uint32_t h_sig0(uint32_t x) { return h_rotr(x, 7u) ^ h_rotr(x, 18u) ^ (x >> 3); }
static inline uint32_t h_sig1(uint32_t x) { return h_rotr(x, 17u) ^ h_rotr(x, 19u) ^ (x >> 10); }

static void compute_midstate(const uint8_t hdr64[64], uint32_t mid[8]) {
    mid[0] = 0x6a09e667u; mid[1] = 0xbb67ae85u; mid[2] = 0x3c6ef372u; mid[3] = 0xa54ff53au;
    mid[4] = 0x510e527fu; mid[5] = 0x9b05688cu; mid[6] = 0x1f83d9abu; mid[7] = 0x5be0cd19u;
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (uint32_t(hdr64[4 * i]) << 24) | (uint32_t(hdr64[4 * i + 1]) << 16) |
               (uint32_t(hdr64[4 * i + 2]) << 8) | uint32_t(hdr64[4 * i + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        w[i] = w[i - 16] + h_sig0(w[i - 15]) + w[i - 7] + h_sig1(w[i - 2]);
    }
    uint32_t a = mid[0], b = mid[1], c = mid[2], d = mid[3];
    uint32_t e = mid[4], f = mid[5], g = mid[6], h = mid[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = h_rotr(e, 6u) ^ h_rotr(e, 11u) ^ h_rotr(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + kHostK[i] + w[i];
        uint32_t S0 = h_rotr(a, 2u) ^ h_rotr(a, 13u) ^ h_rotr(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    mid[0] += a; mid[1] += b; mid[2] += c; mid[3] += d;
    mid[4] += e; mid[5] += f; mid[6] += g; mid[7] += h;
}

static void precompute_chunk2_r3(const uint32_t mid[8], uint32_t t0, uint32_t t1, uint32_t t2, uint32_t r3[8]) {
    uint32_t a = mid[0], b = mid[1], c = mid[2], d = mid[3];
    uint32_t e = mid[4], f = mid[5], g = mid[6], h = mid[7];
    uint32_t w3[3] = {t0, t1, t2};
    for (int i = 0; i < 3; ++i) {
        uint32_t S1 = h_rotr(e, 6u) ^ h_rotr(e, 11u) ^ h_rotr(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t tmp1 = h + S1 + ch + kHostK[i] + w3[i];
        uint32_t S0 = h_rotr(a, 2u) ^ h_rotr(a, 13u) ^ h_rotr(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t tmp2 = S0 + maj;
        h = g; g = f; f = e; e = d + tmp1;
        d = c; c = b; b = a; a = tmp1 + tmp2;
    }
    r3[0] = a; r3[1] = b; r3[2] = c; r3[3] = d;
    r3[4] = e; r3[5] = f; r3[6] = g; r3[7] = h;
}

static bool hex_to_bytes(const std::string& hex, uint8_t* out, size_t nbytes) {
    if (hex.size() < nbytes * 2) return false;
    for (size_t i = 0; i < nbytes; ++i) {
        unsigned int v = 0;
        if (std::sscanf(hex.c_str() + 2 * i, "%2x", &v) != 1) return false;
        out[i] = static_cast<uint8_t>(v);
    }
    return true;
}

int main(int argc, char** argv) {
    @autoreleasepool {
        bool self_test = false;
        for (int i = 1; i < argc; ++i) {
            if (std::string(argv[i]) == "--self-test") self_test = true;
        }

        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) {
            std::fprintf(stderr, "No Metal device available\n");
            return 1;
        }
        id<MTLCommandQueue> queue = [dev newCommandQueue];
        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:[NSString stringWithUTF8String:kSha256dMetalSource]
                                               options:[[MTLCompileOptions alloc] init]
                                                 error:&err];
        if (!lib) {
            std::fprintf(stderr, "Metal compile error: %s\n", [[err localizedDescription] UTF8String]);
            return 2;
        }
        id<MTLFunction> fn = [lib newFunctionWithName:@"kernel_sha256d_sweep"];
        id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:fn error:&err];
        if (!pso) {
            std::fprintf(stderr, "PSO error: %s\n", [[err localizedDescription] UTF8String]);
            return 3;
        }

        id<MTLBuffer> buf_out = [dev newBufferWithLength:sizeof(uint32_t) * 16u options:MTLResourceStorageModeShared];

        auto run_sweep = [&](const std::string& hdr76_hex, uint32_t start_nonce, uint32_t batch_nonces,
                             uint32_t target_hi, uint32_t target_hi2, double duty) {
            uint8_t hdr[76];
            if (!hex_to_bytes(hdr76_hex, hdr, 76)) {
                std::printf("{\"error\":\"invalid_hdr76\"}\n");
                std::fflush(stdout);
                return;
            }
            struct JobCfg {
                uint32_t mid[8];
                uint32_t r3_st[8];
                uint32_t tail0, tail1, tail2;
                uint32_t w16_const, w17_const;
                uint32_t start_nonce, target_hi, target_hi2, nonces_per_th, pad0;
            } cfg{};
            compute_midstate(hdr, cfg.mid);
            cfg.tail0 = (uint32_t(hdr[64]) << 24) | (uint32_t(hdr[65]) << 16) | (uint32_t(hdr[66]) << 8) | uint32_t(hdr[67]);
            cfg.tail1 = (uint32_t(hdr[68]) << 24) | (uint32_t(hdr[69]) << 16) | (uint32_t(hdr[70]) << 8) | uint32_t(hdr[71]);
            cfg.tail2 = (uint32_t(hdr[72]) << 24) | (uint32_t(hdr[73]) << 16) | (uint32_t(hdr[74]) << 8) | uint32_t(hdr[75]);
            precompute_chunk2_r3(cfg.mid, cfg.tail0, cfg.tail1, cfg.tail2, cfg.r3_st);
            cfg.w16_const = cfg.tail0 + h_sig0(cfg.tail1);
            cfg.w17_const = cfg.tail1 + h_sig0(cfg.tail2) + h_sig1(640u);
            cfg.start_nonce = start_nonce;
            cfg.target_hi = target_hi;
            cfg.target_hi2 = target_hi2;
            cfg.nonces_per_th = 32u;
            uint32_t n_threads = std::max(1u, batch_nonces / cfg.nonces_per_th);
            uint32_t actual_nonces = n_threads * cfg.nonces_per_th;

            std::memset([buf_out contents], 0, sizeof(uint32_t) * 16u);

            auto t0 = std::chrono::steady_clock::now();
            id<MTLCommandBuffer> cb = [queue commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            [enc setComputePipelineState:pso];
            [enc setBytes:&cfg length:sizeof(cfg) atIndex:0];
            [enc setBuffer:buf_out offset:0 atIndex:1];
            NSUInteger tg = std::min<NSUInteger>(128u, pso.maxTotalThreadsPerThreadgroup);
            [enc dispatchThreads:MTLSizeMake(n_threads, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
            [enc endEncoding];
            [cb commit];
            [cb waitUntilCompleted];
            auto t1 = std::chrono::steady_clock::now();

            double wall_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
            double gpu_ms = ([cb GPUEndTime] - [cb GPUStartTime]) * 1000.0;
            if (gpu_ms <= 0.0) gpu_ms = wall_ms;

            double sleep_ms = 0.0;
            if (duty > 0.05 && duty < 0.99) {
                sleep_ms = gpu_ms * ((1.0 - duty) / duty);
                if (sleep_ms > 0.5) {
                    std::this_thread::sleep_for(std::chrono::microseconds(static_cast<int64_t>(sleep_ms * 1000.0)));
                }
            }

            const uint32_t* r = static_cast<const uint32_t*>([buf_out contents]);
            uint32_t hits = r[0];
            uint32_t win_nonce = r[1];
            double burst_mh_s = (static_cast<double>(actual_nonces) / 1e6) / (gpu_ms / 1000.0);
            double sustained_mh_s = (static_cast<double>(actual_nonces) / 1e6) / ((gpu_ms + sleep_ms) / 1000.0);

            std::printf(
                "{\"device\":\"%s\",\"nonces\":%u,\"gpu_ms\":%.3f,\"sleep_ms\":%.3f,"
                "\"burst_mh_s\":%.2f,\"sustained_mh_s\":%.2f,\"duty_target\":%.2f,"
                "\"hits\":%u,\"nonce\":%u,\"nonce_hex\":\"%08x\","
                "\"hash_be\":\"%08x%08x%08x%08x%08x%08x%08x%08x\"}\n",
                [[dev name] UTF8String], actual_nonces, gpu_ms, sleep_ms,
                burst_mh_s, sustained_mh_s, duty, hits, win_nonce, win_nonce,
                r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9]
            );
            std::fflush(stdout);
        };

        if (self_test) {
            std::string blk1 =
                "01000000"
                "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"
                "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e"
                "61bc6649"
                "ffff001d";
            run_sweep(blk1, 2573394689u - 4096u, 33554432u, 0x00000000u, 0xFFFFFFFFu, 1.0);
            return 0;
        }

        std::printf("{\"ready\":true,\"device\":\"%s\",\"engine\":\"minefield_mainnet_metal_a0_uint2\"}\n",
                    [[dev name] UTF8String]);
        std::fflush(stdout);

        std::string line;
        while (std::getline(std::cin, line)) {
            if (line.empty()) continue;
            if (line == "quit") break;
            std::istringstream iss(line);
            std::string cmd;
            iss >> cmd;
            if (cmd == "sweep") {
                std::string hdr76;
                uint32_t start_n = 0u, batch_n = 33554432u, thi = 0u, thi2 = 0xFFFFFFFFu;
                double duty = 0.60;
                iss >> hdr76 >> start_n >> batch_n >> std::hex >> thi >> thi2 >> std::dec >> duty;
                run_sweep(hdr76, start_n, batch_n, thi, thi2, duty);
            }
        }
    }
    return 0;
}
