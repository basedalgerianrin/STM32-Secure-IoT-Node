/*
 * security.c
 *
 * Signed telemetry with replay protection - see security.h for the format.
 * Self-contained HMAC-SHA256 (FIPS 180-4 / RFC 2104) - no mbedTLS needed.
 * Done in software because the STM32L475 has no hash hardware.
 */

#include "security.h"
#include "SecretKey.h"      /* defines SECRET_KEY - keep this file out of git */
#include <stdio.h>
#include <string.h>

static uint32_t s_session;          /* this boot's random session id */
static uint32_t s_tx_counter;       /* last counter we sent */
static uint32_t s_last_rx_counter;  /* highest valid counter we accepted */

void sec_init(uint32_t session_id)
{
	s_session = session_id;
	s_tx_counter = 0;
	s_last_rx_counter = 0;
}

/* ---------------- SHA-256 ---------------- */
typedef struct {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t  data[64];
	uint32_t datalen;
} sha256_ctx;

static const uint32_t K[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ROTR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_transform(sha256_ctx *c, const uint8_t d[64])
{
	uint32_t w[64], a, b, cc, dd, e, f, g, h, t1, t2;
	int i;
	for (i = 0; i < 16; i++)
		w[i] = ((uint32_t)d[4*i] << 24) | ((uint32_t)d[4*i+1] << 16) | ((uint32_t)d[4*i+2] << 8) | d[4*i+3];
	for (; i < 64; i++) {
		uint32_t s0 = ROTR(w[i-15],7) ^ ROTR(w[i-15],18) ^ (w[i-15] >> 3);
		uint32_t s1 = ROTR(w[i-2],17) ^ ROTR(w[i-2],19) ^ (w[i-2] >> 10);
		w[i] = w[i-16] + s0 + w[i-7] + s1;
	}
	a = c->state[0]; b = c->state[1]; cc = c->state[2]; dd = c->state[3];
	e = c->state[4]; f = c->state[5]; g = c->state[6]; h = c->state[7];
	for (i = 0; i < 64; i++) {
		t1 = h + (ROTR(e,6) ^ ROTR(e,11) ^ ROTR(e,25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
		t2 = (ROTR(a,2) ^ ROTR(a,13) ^ ROTR(a,22)) + ((a & b) ^ (a & cc) ^ (b & cc));
		h = g; g = f; f = e; e = dd + t1; dd = cc; cc = b; b = a; a = t1 + t2;
	}
	c->state[0] += a; c->state[1] += b; c->state[2] += cc; c->state[3] += dd;
	c->state[4] += e; c->state[5] += f; c->state[6] += g; c->state[7] += h;
}

static void sha256_init(sha256_ctx *c)
{
	static const uint32_t H0[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
	                               0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
	memcpy(c->state, H0, sizeof(H0));
	c->bitlen = 0;
	c->datalen = 0;
}

static void sha256_update(sha256_ctx *c, const uint8_t *data, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		c->data[c->datalen++] = data[i];
		if (c->datalen == 64) {
			sha256_transform(c, c->data);
			c->bitlen += 512;
			c->datalen = 0;
		}
	}
}

static void sha256_final(sha256_ctx *c, uint8_t out[32])
{
	uint32_t i = c->datalen;
	c->bitlen += (uint64_t)c->datalen * 8;
	c->data[i++] = 0x80;
	if (i > 56) {
		while (i < 64) c->data[i++] = 0;
		sha256_transform(c, c->data);
		i = 0;
	}
	while (i < 56) c->data[i++] = 0;
	for (int j = 7; j >= 0; j--) c->data[i++] = (uint8_t)(c->bitlen >> (8 * j));
	sha256_transform(c, c->data);
	for (i = 0; i < 8; i++) {
		out[4*i]   = (uint8_t)(c->state[i] >> 24);
		out[4*i+1] = (uint8_t)(c->state[i] >> 16);
		out[4*i+2] = (uint8_t)(c->state[i] >> 8);
		out[4*i+3] = (uint8_t)(c->state[i]);
	}
}

/* ---------------- HMAC-SHA256 (RFC 2104) ---------------- */
static void hmac_sha256(const uint8_t *key, size_t keylen,
                        const uint8_t *msg, size_t msglen, uint8_t out[32])
{
	uint8_t k[64], pad[64], inner[32];
	sha256_ctx c;

	memset(k, 0, sizeof(k));
	if (keylen > 64) {                       /* long keys are hashed first */
		sha256_init(&c); sha256_update(&c, key, keylen); sha256_final(&c, k);
	} else {
		memcpy(k, key, keylen);
	}

	for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;   /* inner hash */
	sha256_init(&c); sha256_update(&c, pad, 64); sha256_update(&c, msg, msglen);
	sha256_final(&c, inner);

	for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;   /* outer hash */
	sha256_init(&c); sha256_update(&c, pad, 64); sha256_update(&c, inner, 32);
	sha256_final(&c, out);

	memset(k, 0, sizeof(k));                 /* wipe key material from the stack */
	memset(pad, 0, sizeof(pad));
}

/* HMAC-SHA256 of msg, written as 64 lowercase hex chars + '\0' */
static int hmac_hex(const char *msg, size_t len, char out_hex[65])
{
	uint8_t mac[32];
	hmac_sha256((const uint8_t *)SECRET_KEY, sizeof(SECRET_KEY) - 1,
	            (const uint8_t *)msg, len, mac);
	for (int i = 0; i < 32; i++) {
		sprintf(&out_hex[2 * i], "%02x", mac[i]);
	}
	out_hex[64] = '\0';
	memset(mac, 0, sizeof(mac));
	return 0;
}

/* Constant-time compare: takes the same time whether the first or last
 * character differs, so an attacker can't guess the MAC byte by byte. */
static int ct_equal(const char *a, const char *b, size_t n)
{
	uint8_t diff = 0;
	for (size_t i = 0; i < n; i++) {
		diff |= (uint8_t)(a[i] ^ b[i]);
	}
	return diff == 0;
}

int sec_sign(int32_t temp_tenths, char *out, size_t outlen)
{
	char hex[65];
	int n, m;

	s_tx_counter++;
	n = snprintf(out, outlen, "t=%ld;c=%lu;s=%08lX",
	             (long)temp_tenths, (unsigned long)s_tx_counter, (unsigned long)s_session);
	if (n < 0 || (size_t)n >= outlen) return -1;

	if (hmac_hex(out, (size_t)n, hex) != 0) return -1;

	m = snprintf(out + n, outlen - (size_t)n, ";h=%s", hex);
	if (m < 0 || (size_t)m >= outlen - (size_t)n) return -1;

	return n + m;
}

sec_result_t sec_verify(const char *msg, size_t len, int32_t *temp_tenths)
{
	char buf[SEC_MAX_MSG_LEN];
	char expected[65];
	char *h;
	long t;
	unsigned long c, s;

	/* 1. Size check before touching anything */
	if (len == 0 || len >= sizeof(buf)) return SEC_BAD_FORMAT;
	memcpy(buf, msg, len);
	buf[len] = '\0';

	/* 2. Split into signed part and signature */
	h = strstr(buf, ";h=");
	if (h == NULL || strlen(h + 3) != 64) return SEC_BAD_FORMAT;

	/* 3. Check the signature BEFORE trusting any field */
	if (hmac_hex(buf, (size_t)(h - buf), expected) != 0) return SEC_BAD_FORMAT;
	if (!ct_equal(expected, h + 3, 64)) return SEC_BAD_MAC;

	/* 4. Signature is genuine - now parse the fields */
	if (sscanf(buf, "t=%ld;c=%lu;s=%lx", &t, &c, &s) != 3) return SEC_BAD_FORMAT;

	/* 5. Freshness checks */
	if ((uint32_t)s != s_session) return SEC_WRONG_SESSION;
	if ((uint32_t)c <= s_last_rx_counter) return SEC_REPLAY;

	s_last_rx_counter = (uint32_t)c;
	*temp_tenths = (int32_t)t;
	return SEC_OK;
}

const char *sec_result_str(sec_result_t r)
{
	switch (r) {
	case SEC_OK:            return "OK - authentic and fresh";
	case SEC_BAD_FORMAT:    return "REJECTED - malformed message";
	case SEC_BAD_MAC:       return "REJECTED - forged/modified (bad signature)";
	case SEC_WRONG_SESSION: return "REJECTED - replay from previous boot";
	case SEC_REPLAY:        return "REJECTED - replay (old counter)";
	default:                return "REJECTED - unknown";
	}
}
