#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "reversible_sha256.inc"

static const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static const uint32_t IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

static void compress_and_rewind(const uint32_t msg16[16], uint32_t h[8]) {
    minefield_sha256 m;
    memset(&m, 0, sizeof(m));
    for (int i = 0; i < 8; i++) m.s[i] = h[i];
    for (int i = 0; i < 16; i++) m.w[i] = msg16[i];
    const minefield_sha256 snap = m;

    for (int i = 16; i < 64; i++) {
        sha256_expand_word(&m, i, (int64_t)m.w[i - 16], (int64_t)m.w[i - 15], (int64_t)m.w[i - 7], (int64_t)m.w[i - 2]);
    }
    for (int r = 0; r < 64; r++) {
        sha256_round(&m, (int64_t)K[r], (int64_t)m.w[r]);
    }
    for (int i = 0; i < 8; i++) h[i] += m.s[i];

    /* Rewind all 64 compression rounds + 48 schedule expansions back to snap with zero erasure */
    for (int r = 63; r >= 0; r--) {
        sha256_round_back(&m, (int64_t)K[r], (int64_t)m.w[r]);
    }
    for (int i = 63; i >= 16; i--) {
        sha256_expand_word_back(&m, i, (int64_t)m.w[i - 16], (int64_t)m.w[i - 15], (int64_t)m.w[i - 7], (int64_t)m.w[i - 2]);
    }
    if (memcmp(&m, &snap, sizeof(m)) != 0) {
        fprintf(stderr, "sha256 cavity did not unwind to exact initial state\n");
        __builtin_trap();
    }
}

int main(void) {
    /* Bitcoin mainnet genesis block 80-byte header (nonce 2083236893) */
    static const uint8_t genesis[80] = {
        0x01,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x3b,0xa3,0xed,0xfd,0x7a,0x7b,0x12,0xb2,0x7a,0xc7,0x2c,0x3e,
        0x67,0x76,0x8f,0x61,0x7f,0xc8,0x1b,0xc3,0x88,0x8a,0x51,0x32,
        0x3a,0x9f,0xb8,0xaa,0x4b,0x1e,0x5e,0x4a,
        0x29,0xab,0x5f,0x49,
        0xff,0xff,0x00,0x1d,
        0x1d,0xac,0x2b,0x7c
    };
    uint32_t blk1[16], blk2[16], blk3[16];
    memset(blk1, 0, sizeof(blk1));
    memset(blk2, 0, sizeof(blk2));
    memset(blk3, 0, sizeof(blk3));
    for (int i = 0; i < 16; i++) {
        blk1[i] = ((uint32_t)genesis[i*4] << 24) | ((uint32_t)genesis[i*4+1] << 16) |
                  ((uint32_t)genesis[i*4+2] << 8) | (uint32_t)genesis[i*4+3];
    }
    for (int i = 0; i < 4; i++) {
        blk2[i] = ((uint32_t)genesis[64+i*4] << 24) | ((uint32_t)genesis[64+i*4+1] << 16) |
                  ((uint32_t)genesis[64+i*4+2] << 8) | (uint32_t)genesis[64+i*4+3];
    }
    blk2[4] = 0x80000000u;
    blk2[15] = 640u; /* 80 * 8 bits */

    uint32_t h1[8];
    memcpy(h1, IV, sizeof(h1));
    compress_and_rewind(blk1, h1);
    compress_and_rewind(blk2, h1);

    /* Second SHA-256 pass on 32-byte digest h1 */
    for (int i = 0; i < 8; i++) blk3[i] = h1[i];
    blk3[8] = 0x80000000u;
    blk3[15] = 256u;
    uint32_t h2[8];
    memcpy(h2, IV, sizeof(h2));
    compress_and_rewind(blk3, h2);

    /* Bitcoin block hash is byte-reversed h2; expected genesis hash:
     * 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f */
    uint8_t raw[32];
    for (int i = 0; i < 8; i++) {
        raw[i*4]   = (uint8_t)(h2[i] >> 24);
        raw[i*4+1] = (uint8_t)(h2[i] >> 16);
        raw[i*4+2] = (uint8_t)(h2[i] >> 8);
        raw[i*4+3] = (uint8_t)(h2[i]);
    }
    char hex[65];
    static const char H[17] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        uint8_t b = raw[31 - i];
        hex[i*2] = H[b >> 4];
        hex[i*2+1] = H[b & 15];
    }
    hex[64] = '\0';
    if (strcmp(hex, "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f") != 0) {
        fprintf(stderr, "genesis sha256d mismatch: %s\n", hex);
        return 1;
    }

    printf("%zu bytes, genesis sha256d %.16s, returned\n", sizeof(minefield_sha256), hex + 48);
    return 0;
}
