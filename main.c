#include "scanner.h"

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_result(const ScanResult *res, const char *expected, bool offline) {
    printf("\n----------------------------------------------------------------\n");
    printf("Source       : %s\n", res->from_qr ? "QR Code Image" : "Link / URL");
    printf("Target       : %s\n", res->target);

    if (res->parsed.valid && res->parsed.is_web) {
        printf("Domain       : %s (Host: %s)\n", res->parsed.domain, res->parsed.host);
    } else if (res->parsed.valid) {
        printf("URI Scheme   : %s (Non-web)\n", res->parsed.scheme);
    }

    if (expected && expected[0] != '\0') {
        printf("Expected     : %s\n", expected);
    }

    printf("Authenticity :\n");
    printf("  Brand      : %s\n",
           res->is_known_brand ? "Official known brand domain" : "Unverified / third-party domain");

    if (offline) {
        printf("  DNS / TLS  : Skipped (--offline mode)\n");
    } else if (res->parsed.valid && res->parsed.is_web) {
        if (res->auth.blocked_private_ip) {
            printf("  DNS        : BLOCKED (resolved to private IP %s)\n", res->auth.ip);
        } else if (res->auth.dns_ok) {
            printf("  DNS        : Valid (%s)\n", res->auth.ip);
        } else {
            printf("  DNS        : Failed (domain does not resolve)\n");
        }

        if (res->auth.tls_checked) {
            printf("  TLS / SSL  : %s\n", res->auth.tls_status);
            if (res->auth.tls_issuer[0]) {
                printf("  Issuer     : %s\n", res->auth.tls_issuer);
            }
            if (res->auth.tls_from[0] && res->auth.tls_to[0]) {
                printf("  Valid Dates: %s to %s\n", res->auth.tls_from, res->auth.tls_to);
            }
        } else {
            printf("  TLS / SSL  : Not checked (plain HTTP or DNS failed)\n");
        }
    }

    printf("Threats Found (%zu):\n", res->flag_count);
    if (res->flag_count == 0) {
        printf("  - None detected\n");
    } else {
        for (size_t i = 0; i < res->flag_count; ++i) {
            printf("  - [+%2d] %s\n", res->flags[i].points, res->flags[i].text);
        }
    }

    printf("----------------------------------------------------------------\n");
    printf("Risk Score   : %d / 100\n", res->score);
    printf("Verdict      : %s\n", verdict_name(res->verdict));
    printf("----------------------------------------------------------------\n\n");
}

static int scan_url_action(const char *url, const char *expected, bool offline) {
    ScanResult res;
    check_url_threats(url, expected, false, offline, &res);
    print_result(&res, expected, offline);
    return (int)res.verdict;
}

static int scan_qr_action(const char *image_path, const char *expected, bool offline) {
    char payload[MAX_URL_LEN];
    char err[MAX_MSG_LEN];
    if (!decode_qr_image(image_path, payload, sizeof(payload), err, sizeof(err))) {
        fprintf(stderr, "\n[Error] %s\n\n", err);
        return 3;
    }
    ScanResult res;
    check_url_threats(payload, expected, true, offline, &res);
    print_result(&res, expected, offline);
    return (int)res.verdict;
}

static void read_line(const char *prompt, char *buf, size_t len) {
    printf("%s", prompt);
    fflush(stdout);
    if (!fgets(buf, (int)len, stdin)) {
        buf[0] = '\0';
        return;
    }
    trim_str(buf);
}

static int run_interactive_menu(bool offline) {
    while (1) {
        char choice[16];
        printf("==========================================\n");
        printf("  Link & QR Code Threat Detector (Win11 C)\n");
        printf("==========================================\n");
        printf("1. Scan a Link / URL\n");
        printf("2. Scan a QR Code Image\n");
        printf("3. Exit\n");
        read_line("Choose option (1-3): ", choice, sizeof(choice));

        if (strcmp(choice, "3") == 0 || choice[0] == '\0') {
            printf("Goodbye!\n");
            return 0;
        } else if (strcmp(choice, "1") == 0) {
            char url[MAX_URL_LEN];
            char expected[MAX_HOST_LEN];
            read_line("Enter URL or link: ", url, sizeof(url));
            if (url[0] == '\0') continue;
            read_line("Expected official domain (optional, Enter to skip): ",
                      expected, sizeof(expected));
            scan_url_action(url, expected, offline);
        } else if (strcmp(choice, "2") == 0) {
            char img[512];
            char expected[MAX_HOST_LEN];
            read_line("Enter QR image path (.png/.jpg/.bmp): ", img, sizeof(img));
            if (img[0] == '\0') continue;
            read_line("Expected official domain (optional, Enter to skip): ",
                      expected, sizeof(expected));
            scan_qr_action(img, expected, offline);
        } else {
            printf("Invalid choice. Please enter 1, 2, or 3.\n\n");
        }
    }
}

static void print_help(const char *prog) {
    printf("Simple Link & QR Code Threat Detector (Native Windows C)\n\n");
    printf("Usage:\n");
    printf("  %s                      Start interactive menu\n", prog);
    printf("  %s --url <link>         Scan a URL\n", prog);
    printf("  %s --qr <image_path>    Decode and scan a QR code image\n\n", prog);
    printf("Options:\n");
    printf("  --expect <domain>       Check if link matches expected brand (fake QR check)\n");
    printf("  --offline               Skip live DNS and SSL certificate checks\n");
    printf("  -h, --help              Show this help\n");
}

int main(int argc, char **argv) {
    const char *url = NULL;
    const char *qr_path = NULL;
    const char *expected = NULL;
    bool offline = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_help(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--offline") == 0) {
            offline = true;
        } else if (strcmp(argv[i], "--url") == 0 && i + 1 < argc) {
            url = argv[++i];
        } else if (strcmp(argv[i], "--qr") == 0 && i + 1 < argc) {
            qr_path = argv[++i];
        } else if (strcmp(argv[i], "--expect") == 0 && i + 1 < argc) {
            expected = argv[++i];
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_help(argv[0]);
            return 3;
        }
    }

    if (url && qr_path) {
        fprintf(stderr, "Please provide either --url or --qr, not both.\n");
        return 3;
    }

    bool wsa_started = false;
    if (!offline) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            fprintf(stderr, "Failed to initialize Windows networking.\n");
            return 3;
        }
        wsa_started = true;
    }

    int rc = 0;
    if (argc == 1 || (!url && !qr_path)) {
        rc = run_interactive_menu(offline);
    } else if (url) {
        rc = scan_url_action(url, expected, offline);
    } else {
        rc = scan_qr_action(qr_path, expected, offline);
    }

    if (wsa_started) {
        WSACleanup();
    }
    return rc;
}
