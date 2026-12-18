#include "scanner.h"

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_url_parsing(void) {
    ParsedURL u;
    assert(parse_url("https://www.PayPal.com/signin", &u));
    assert(u.valid && u.is_web);
    assert(strcmp(u.domain, "paypal.com") == 0);
    assert(u.port == 443);

    assert(parse_url("https://google.com@evil-login.xyz/auth", &u));
    assert(u.has_at_trap);
    assert(strcmp(u.host, "evil-login.xyz") == 0);

    assert(parse_url("http://2130706433/admin", &u));
    assert(u.is_ip && !u.is_public_ip);

    assert(parse_url("upi://pay?pa=merchant@bank", &u));
    assert(u.valid && !u.is_web);
    assert(strcmp(u.scheme, "upi") == 0);
    printf("  [PASS] test_url_parsing\n");
}

static void test_ip_checks(void) {
    assert(!is_public_ipv4(0x7F000001u)); /* 127.0.0.1 */
    assert(!is_public_ipv4(0x0A000001u)); /* 10.0.0.1 */
    assert(!is_public_ipv4(0xC0A80101u)); /* 192.168.1.1 */
    assert(!is_public_ipv4(0xA9FEA9FEu)); /* 169.254.169.254 */
    assert(is_public_ipv4(0x08080808u));  /* 8.8.8.8 */
    printf("  [PASS] test_ip_checks\n");
}

static void test_threat_scoring(void) {
    ScanResult res;

    check_url_threats("https://github.com/login", NULL, false, true, &res);
    assert(res.is_known_brand);
    assert(res.verdict == VERDICT_SAFE);

    check_url_threats("http://paypa1-verify.xyz/account/login", NULL, false, true, &res);
    assert(res.verdict == VERDICT_DANGEROUS);
    assert(res.score >= 60);

    check_url_threats("https://google.com", "paypal.com", true, true, &res);
    assert(res.score >= 55);

    check_url_threats("https://google.com@evil.xyz/signin", NULL, false, true, &res);
    assert(!res.is_known_brand);
    assert(res.verdict == VERDICT_DANGEROUS);

    assert(edit_distance("paypa1", "paypal") == 1);
    printf("  [PASS] test_threat_scoring\n");
}

static void test_qr_error(void) {
    char payload[MAX_URL_LEN];
    char err[MAX_MSG_LEN];
    assert(!decode_qr_image("missing_qr.png", payload, sizeof(payload), err, sizeof(err)));
    assert(err[0] != '\0');
    printf("  [PASS] test_qr_error\n");
}

int main(void) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    printf("Running simple scanner tests...\n");
    test_url_parsing();
    test_ip_checks();
    test_threat_scoring();
    test_qr_error();
    printf("All tests passed!\n");

    WSACleanup();
    return 0;
}
