#ifndef SCANNER_H
#define SCANNER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MAX_URL_LEN  2048
#define MAX_HOST_LEN  256
#define MAX_FLAGS      20
#define MAX_MSG_LEN   200

typedef enum {
    VERDICT_SAFE = 0,
    VERDICT_SUSPICIOUS,
    VERDICT_DANGEROUS
} Verdict;

typedef struct {
    char scheme[32];
    char userinfo[MAX_HOST_LEN];
    char host[MAX_HOST_LEN];
    char domain[MAX_HOST_LEN];
    char tld[64];
    char path[1024];
    int  port;
    bool valid;
    bool has_scheme;
    bool is_web;
    bool has_at_trap;
    bool is_ip;
    bool is_public_ip;
    int  subdomains;
} ParsedURL;

typedef struct {
    bool dns_ok;
    bool blocked_private_ip;
    char ip[64];

    bool tls_checked;
    bool tls_valid;
    char tls_issuer[160];
    char tls_from[32];
    char tls_to[32];
    char tls_status[128];
} AuthInfo;

typedef struct {
    char text[MAX_MSG_LEN];
    int  points;
} ThreatFlag;

typedef struct {
    char target[MAX_URL_LEN];
    bool from_qr;
    bool is_known_brand;
    int  score;
    Verdict verdict;
    ThreatFlag flags[MAX_FLAGS];
    size_t flag_count;
    ParsedURL parsed;
    AuthInfo auth;
} ScanResult;

/* Shared string & report helpers */
void safe_copy(char *dst, const char *src, size_t dst_size);
void to_lower_str(char *s);
void trim_str(char *s);
void add_flag(ScanResult *res, int points, const char *fmt, ...);
const char *verdict_name(Verdict v);

/* URL parsing & threat heuristics (url_check.c) */
bool parse_url(const char *input, ParsedURL *out);
int  edit_distance(const char *a, const char *b);
void check_url_threats(const char *input,
                       const char *expected_domain,
                       bool from_qr,
                       bool offline,
                       ScanResult *res);

/* Live Windows DNS + WinHTTP TLS authenticity check (net_check.c) */
bool is_public_ipv4(uint32_t ip_host_order);
bool is_public_ipv6(const uint8_t addr[16]);
void check_domain_authenticity(const ParsedURL *url, AuthInfo *auth, ScanResult *res);

/* QR code image decoder using stb_image + ZBar (qr_check.c) */
bool decode_qr_image(const char *image_path, char *out_payload, size_t out_len,
                     char *err_out, size_t err_len);

#endif /* SCANNER_H */
