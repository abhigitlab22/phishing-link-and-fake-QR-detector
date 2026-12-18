#include "scanner.h"

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const OFFICIAL_BRANDS[] = {
    "google.com", "paypal.com", "microsoft.com", "apple.com",
    "amazon.com", "github.com", "netflix.com", "instagram.com",
    "facebook.com", "linkedin.com", "razorpay.com", "paytm.com",
    "phonepe.com", "chase.com", "sbi.co.in", "hdfcbank.com", "icicibank.com"
};

static const char *const SHORTENERS[] = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy",
    "cutt.ly", "ow.ly", "is.gd", "shorturl.at"
};

static const char *const RISKY_TLDS[] = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq",
    "zip", "mov", "click", "work", "buzz", "icu"
};

static const char *const BAD_EXTENSIONS[] = {
    ".exe", ".apk", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".iso"
};

static const char *const PHISH_KEYWORDS[] = {
    "login", "signin", "verify", "update", "secure", "account",
    "password", "bank", "wallet", "otp", "kyc", "urgent", "confirm"
};

void safe_copy(char *dst, const char *src, size_t dst_size) {
    if (!dst || dst_size == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strnlen(src, dst_size - 1);
    memcpy(dst, src, len);
    dst[len] = '\0';
}

void to_lower_str(char *s) {
    if (!s) return;
    for (; *s; ++s) {
        *s = (char)tolower((unsigned char)*s);
    }
}

void trim_str(char *s) {
    if (!s || *s == '\0') return;
    size_t len = strlen(s);
    size_t start = 0;
    while (start < len && isspace((unsigned char)s[start])) start++;
    size_t end = len;
    while (end > start && isspace((unsigned char)s[end - 1])) end--;
    size_t n = end - start;
    if (start > 0 && n > 0) memmove(s, s + start, n);
    s[n] = '\0';
}

void add_flag(ScanResult *res, int points, const char *fmt, ...) {
    if (!res) return;
    res->score += points;
    if (res->score < 0) res->score = 0;
    if (res->score > 100) res->score = 100;

    if (res->flag_count >= MAX_FLAGS) return;
    ThreatFlag *f = &res->flags[res->flag_count++];
    f->points = points;

    va_list args;
    va_start(args, fmt);
    vsnprintf(f->text, sizeof(f->text), fmt ? fmt : "", args);
    va_end(args);
}

const char *verdict_name(Verdict v) {
    switch (v) {
        case VERDICT_SAFE:       return "SAFE";
        case VERDICT_SUSPICIOUS: return "SUSPICIOUS";
        case VERDICT_DANGEROUS:  return "DANGEROUS / PHISHING";
        default:                 return "UNKNOWN";
    }
}

static bool has_non_web_prefix(const char *s) {
    static const char *const prefixes[] = {
        "javascript:", "data:", "vbscript:", "file:", "smb:",
        "upi:", "tel:", "sms:", "mailto:", "wifi:"
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); ++i) {
        size_t plen = strlen(prefixes[i]);
        if (strlen(s) >= plen) {
            bool match = true;
            for (size_t j = 0; j < plen; ++j) {
                if ((char)tolower((unsigned char)s[j]) != prefixes[i][j]) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
    }
    return false;
}

static bool is_two_level_cctld(const char *a, const char *b) {
    static const char *const pairs[] = {
        "co.uk", "org.uk", "ac.uk", "co.in", "org.in", "gov.in",
        "com.au", "co.jp", "com.br", "co.za", "com.sg"
    };
    char buf[MAX_HOST_LEN * 2 + 2];
    snprintf(buf, sizeof(buf), "%s.%s", a, b);
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); ++i) {
        if (strcmp(buf, pairs[i]) == 0) return true;
    }
    return false;
}

static void split_domain_labels(ParsedURL *out) {
    if (out->host[0] == '\0' || out->is_ip) {
        safe_copy(out->domain, out->host, sizeof(out->domain));
        return;
    }

    char copy[MAX_HOST_LEN];
    safe_copy(copy, out->host, sizeof(copy));

    const char *labels[32];
    int count = 0;
    char *p = copy;
    labels[count++] = p;
    while (*p && count < 32) {
        if (*p == '.') {
            *p = '\0';
            labels[count++] = p + 1;
        }
        p++;
    }

    safe_copy(out->tld, labels[count - 1], sizeof(out->tld));

    if (count == 1) {
        safe_copy(out->domain, labels[0], sizeof(out->domain));
        out->subdomains = 0;
        return;
    }

    char tmp[MAX_HOST_LEN * 3 + 4];
    if (count >= 3 && is_two_level_cctld(labels[count - 2], labels[count - 1])) {
        snprintf(tmp, sizeof(tmp), "%s.%s.%s",
                 labels[count - 3], labels[count - 2], labels[count - 1]);
        safe_copy(out->domain, tmp, sizeof(out->domain));
        out->subdomains = count - 3;
    } else {
        snprintf(tmp, sizeof(tmp), "%s.%s", labels[count - 2], labels[count - 1]);
        safe_copy(out->domain, tmp, sizeof(out->domain));
        out->subdomains = count - 2;
    }
}

static bool try_parse_single_int_ip(const char *host, uint32_t *out_ip) {
    if (!host || !isdigit((unsigned char)host[0])) return false;
    errno = 0;
    char *end = NULL;
    unsigned long val = strtoul(host, &end, 0);
    if (errno != 0 || end == host || *end != '\0' || val > 0xFFFFFFFFul) {
        return false;
    }
    *out_ip = (uint32_t)val;
    return true;
}

bool parse_url(const char *input, ParsedURL *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    out->port = -1;
    if (!input) return false;

    char raw[MAX_URL_LEN];
    safe_copy(raw, input, sizeof(raw));
    trim_str(raw);
    if (raw[0] == '\0') return false;

    for (const char *c = raw; *c; ++c) {
        unsigned char uc = (unsigned char)*c;
        if (uc < 0x20 || uc == 0x7F) return false;
    }

    const char *cur = raw;
    const char *sep = strstr(cur, "://");
    if (sep && sep > cur) {
        const char *slash = strpbrk(cur, "/?#");
        if (!slash || sep < slash) {
            size_t slen = (size_t)(sep - cur);
            if (slen >= sizeof(out->scheme)) return false;
            memcpy(out->scheme, cur, slen);
            out->scheme[slen] = '\0';
            to_lower_str(out->scheme);
            out->has_scheme = true;
            out->is_web = (strcmp(out->scheme, "http") == 0 ||
                           strcmp(out->scheme, "https") == 0);
            cur = sep + 3;
        }
    }

    if (!out->has_scheme && has_non_web_prefix(cur)) {
        const char *colon = strchr(cur, ':');
        size_t slen = (size_t)(colon - cur);
        if (slen >= sizeof(out->scheme)) return false;
        memcpy(out->scheme, cur, slen);
        out->scheme[slen] = '\0';
        to_lower_str(out->scheme);
        out->has_scheme = true;
        out->is_web = false;
        safe_copy(out->path, colon + 1, sizeof(out->path));
        out->valid = true;
        return true;
    }

    if (!out->has_scheme) {
        safe_copy(out->scheme, "http", sizeof(out->scheme));
        out->is_web = true;
    }

    if (!out->is_web) {
        safe_copy(out->path, cur, sizeof(out->path));
        out->valid = true;
        return true;
    }

    const char *path_start = strpbrk(cur, "/?#");
    size_t auth_len = path_start ? (size_t)(path_start - cur) : strlen(cur);
    if (auth_len == 0 || auth_len >= MAX_HOST_LEN * 2) return false;

    char authority[MAX_HOST_LEN * 2];
    memcpy(authority, cur, auth_len);
    authority[auth_len] = '\0';

    char *at = strrchr(authority, '@');
    const char *hostport = authority;
    if (at) {
        *at = '\0';
        safe_copy(out->userinfo, authority, sizeof(out->userinfo));
        out->has_at_trap = true;
        hostport = at + 1;
    }

    if (hostport[0] == '[') {
        const char *rb = strchr(hostport + 1, ']');
        if (!rb) return false;
        size_t hlen = (size_t)(rb - (hostport + 1));
        if (hlen == 0 || hlen >= sizeof(out->host)) return false;
        memcpy(out->host, hostport + 1, hlen);
        out->host[hlen] = '\0';
        if (rb[1] == ':') {
            out->port = atoi(rb + 2);
            if (out->port <= 0 || out->port > 65535) return false;
        }
    } else {
        const char *colon = strchr(hostport, ':');
        if (colon) {
            size_t hlen = (size_t)(colon - hostport);
            if (hlen == 0 || hlen >= sizeof(out->host)) return false;
            memcpy(out->host, hostport, hlen);
            out->host[hlen] = '\0';
            out->port = atoi(colon + 1);
            if (out->port <= 0 || out->port > 65535) return false;
        } else {
            safe_copy(out->host, hostport, sizeof(out->host));
        }
    }

    to_lower_str(out->host);
    size_t hlen = strlen(out->host);
    if (hlen > 1 && out->host[hlen - 1] == '.') {
        out->host[hlen - 1] = '\0';
    }
    if (out->host[0] == '\0') return false;

    if (out->port <= 0) {
        out->port = (strcmp(out->scheme, "https") == 0) ? 443 : 80;
    }

    struct in_addr v4;
    struct in6_addr v6;
    uint32_t int_ip = 0;
    if (inet_pton(AF_INET, out->host, &v4) == 1) {
        out->is_ip = true;
        out->is_public_ip = is_public_ipv4(ntohl(v4.s_addr));
    } else if (try_parse_single_int_ip(out->host, &int_ip)) {
        out->is_ip = true;
        out->is_public_ip = is_public_ipv4(int_ip);
    } else if (inet_pton(AF_INET6, out->host, &v6) == 1) {
        out->is_ip = true;
        out->is_public_ip = is_public_ipv6(v6.s6_addr);
    }

    split_domain_labels(out);

    if (path_start) {
        safe_copy(out->path, path_start, sizeof(out->path));
    } else {
        safe_copy(out->path, "/", sizeof(out->path));
    }

    out->valid = true;
    return true;
}

int edit_distance(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    if (lb > 127) lb = 127;
    int dp[128];
    for (size_t j = 0; j <= lb; ++j) dp[j] = (int)j;
    for (size_t i = 1; i <= la; ++i) {
        int prev = dp[0];
        dp[0] = (int)i;
        for (size_t j = 1; j <= lb; ++j) {
            int saved = dp[j];
            int cost = (a[i - 1] == b[j - 1]) ? 0 : 1;
            int m = dp[j] + 1;
            if (dp[j - 1] + 1 < m) m = dp[j - 1] + 1;
            if (prev + cost < m) m = prev + cost;
            dp[j] = m;
            prev = saved;
        }
    }
    return dp[lb];
}

static void normalize_homoglyphs(const char *src, char *dst, size_t dst_size) {
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 1 < dst_size; ++i) {
        char c = (char)tolower((unsigned char)src[i]);
        char n = (char)tolower((unsigned char)src[i + 1]);
        if (c == 'r' && n == 'n') {
            dst[j++] = 'm';
            i++;
            continue;
        }
        switch (c) {
            case '0': c = 'o'; break;
            case '1': c = 'l'; break;
            case '3': c = 'e'; break;
            case '4': c = 'a'; break;
            case '5': c = 's'; break;
            case '7': c = 't'; break;
            default: break;
        }
        dst[j++] = c;
    }
    dst[j] = '\0';
}

static void first_label(const char *domain, char *out, size_t out_size) {
    safe_copy(out, domain, out_size);
    char *dot = strchr(out, '.');
    if (dot) *dot = '\0';
}

static bool matches_domain_or_sub(const ParsedURL *u, const char *expected) {
    if (!expected || expected[0] == '\0') return true;
    char exp[MAX_HOST_LEN];
    safe_copy(exp, expected, sizeof(exp));
    trim_str(exp);
    to_lower_str(exp);

    if (strcmp(u->host, exp) == 0 || strcmp(u->domain, exp) == 0) return true;
    size_t hl = strlen(u->host), el = strlen(exp);
    return (hl > el + 1 && u->host[hl - el - 1] == '.' &&
            strcmp(u->host + (hl - el), exp) == 0);
}

static bool in_list(const char *needle, const char *const *list, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        if (strcmp(needle, list[i]) == 0) return true;
    }
    return false;
}

static bool ends_with_ci(const char *str, const char *suffix) {
    size_t sl = strlen(str), sufl = strlen(suffix);
    if (sl < sufl) return false;
    const char *p = str + (sl - sufl);
    for (size_t i = 0; i < sufl; ++i) {
        if (tolower((unsigned char)p[i]) != tolower((unsigned char)suffix[i])) {
            return false;
        }
    }
    return true;
}

void check_url_threats(const char *input,
                       const char *expected_domain,
                       bool from_qr,
                       bool offline,
                       ScanResult *res) {
    if (!res) return;
    memset(res, 0, sizeof(*res));
    res->from_qr = from_qr;
    safe_copy(res->target, input ? input : "", sizeof(res->target));

    ParsedURL *u = &res->parsed;
    if (!parse_url(res->target, u)) {
        add_flag(res, 50, "Invalid or malformed URL syntax");
        res->verdict = VERDICT_SUSPICIOUS;
        return;
    }

    if (!u->is_web) {
        if (strcmp(u->scheme, "javascript") == 0 ||
            strcmp(u->scheme, "data") == 0 ||
            strcmp(u->scheme, "file") == 0 ||
            strcmp(u->scheme, "smb") == 0) {
            add_flag(res, 75, "Dangerous non-web URI scheme '%s:'", u->scheme);
        } else if (strcmp(u->scheme, "upi") == 0) {
            add_flag(res, 30, "UPI payment QR link ('upi://') - verify recipient carefully");
        } else {
            add_flag(res, 25, "Non-web action URI ('%s:') - confirm intent before opening",
                     u->scheme);
        }
        if (expected_domain && expected_domain[0] != '\0') {
            add_flag(res, 55, "Spoofed QR: expected '%s', got '%s:' URI",
                     expected_domain, u->scheme);
        }
        res->verdict = (res->score >= 60) ? VERDICT_DANGEROUS :
                       (res->score >= 25) ? VERDICT_SUSPICIOUS : VERDICT_SAFE;
        return;
    }

    /* Check expected official domain (if user provided one) */
    if (expected_domain && expected_domain[0] != '\0' &&
        !matches_domain_or_sub(u, expected_domain)) {
        add_flag(res, 55, "Domain mismatch: expected '%s', found '%s'",
                 expected_domain, u->host);
    }

    /* Check if this matches a built-in official brand domain */
    if (!u->has_at_trap && !u->is_ip &&
        in_list(u->domain, OFFICIAL_BRANDS, sizeof(OFFICIAL_BRANDS) / sizeof(OFFICIAL_BRANDS[0]))) {
        res->is_known_brand = true;
    }

    if (u->has_at_trap) {
        add_flag(res, 45, "URL contains '@' redirect/userinfo trap ('%s@%s')",
                 u->userinfo, u->host);
    }

    if (u->is_ip) {
        add_flag(res, 40, "Uses raw/numeric IP address '%s' instead of a domain name", u->host);
        if (!u->is_public_ip) {
            add_flag(res, 35, "IP '%s' is private/loopback (local network / SSRF risk)", u->host);
        }
    }

    if (!u->has_scheme || strcmp(u->scheme, "http") == 0) {
        add_flag(res, 12, "Unencrypted HTTP link (missing HTTPS)");
    }

    if (u->port != 80 && u->port != 443) {
        add_flag(res, 20, "Uses unusual web port %d", u->port);
    }

    if (strstr(u->host, "xn--") != NULL) {
        add_flag(res, 35, "Punycode ('xn--') homograph domain detected");
    }

    if (in_list(u->domain, SHORTENERS, sizeof(SHORTENERS) / sizeof(SHORTENERS[0]))) {
        add_flag(res, 25, "URL shortener '%s' hides the true destination", u->domain);
    }

    if (!u->is_ip && in_list(u->tld, RISKY_TLDS, sizeof(RISKY_TLDS) / sizeof(RISKY_TLDS[0]))) {
        add_flag(res, 20, "Uses high-abuse TLD '.%s'", u->tld);
    }

    for (size_t i = 0; i < sizeof(BAD_EXTENSIONS) / sizeof(BAD_EXTENSIONS[0]); ++i) {
        if (ends_with_ci(u->path, BAD_EXTENSIONS[i])) {
            add_flag(res, 45, "Points directly to executable/installer file '%s'",
                     BAD_EXTENSIONS[i]);
            break;
        }
    }

    if (u->subdomains >= 3) {
        add_flag(res, 18, "Excessive subdomain depth (%d subdomains)", u->subdomains);
    }

    /* Brand impersonation & typosquatting check */
    if (!u->is_ip && !res->is_known_brand) {
        char lbl[MAX_HOST_LEN], norm[MAX_HOST_LEN];
        first_label(u->domain, lbl, sizeof(lbl));
        normalize_homoglyphs(lbl, norm, sizeof(norm));

        for (size_t i = 0; i < sizeof(OFFICIAL_BRANDS) / sizeof(OFFICIAL_BRANDS[0]); ++i) {
            const char *brand = OFFICIAL_BRANDS[i];
            char blbl[MAX_HOST_LEN];
            first_label(brand, blbl, sizeof(blbl));
            size_t blen = strlen(blbl);

            if (strstr(u->host, brand) != NULL) {
                add_flag(res, 40, "Spoofed subdomain embeds official brand '%s'", brand);
                break;
            }
            if (blen >= 4 && (strstr(lbl, blbl) != NULL || strstr(norm, blbl) != NULL)) {
                add_flag(res, 35, "Domain '%s' impersonates brand '%s'", u->domain, blbl);
                break;
            }
            if (blen >= 4) {
                int d1 = edit_distance(lbl, blbl);
                int d2 = edit_distance(norm, blbl);
                int best = (d2 < d1) ? d2 : d1;
                if (best <= (blen >= 7 ? 2 : 1)) {
                    add_flag(res, 35, "Typosquatting: '%s' mimics '%s' (edit distance %d)",
                             u->domain, brand, best);
                    break;
                }
            }
        }
    }

    /* Phishing keywords on unknown domains */
    if (!res->is_known_brand) {
        char host_l[MAX_HOST_LEN], path_l[1024];
        safe_copy(host_l, u->host, sizeof(host_l));
        safe_copy(path_l, u->path, sizeof(path_l));
        to_lower_str(host_l);
        to_lower_str(path_l);

        int host_hits = 0, path_hits = 0;
        for (size_t i = 0; i < sizeof(PHISH_KEYWORDS) / sizeof(PHISH_KEYWORDS[0]); ++i) {
            if (strstr(host_l, PHISH_KEYWORDS[i])) host_hits++;
            if (strstr(path_l, PHISH_KEYWORDS[i])) path_hits++;
        }
        if (host_hits >= 1) {
            add_flag(res, 20, "Domain name contains sensitive phishing keyword(s)");
        }
        if (path_hits >= 2) {
            add_flag(res, 12, "URL path contains multiple credential/urgency keywords");
        }
    }

    /* Live DNS + TLS authenticity verification (no webpage content downloaded) */
    if (!offline) {
        if (u->is_ip && !u->is_public_ip) {
            add_flag(res, 35, "Blocked live probe to private/loopback IP '%s'", u->host);
        } else {
            check_domain_authenticity(u, &res->auth, res);
        }
    }

    if (res->score >= 60) {
        res->verdict = VERDICT_DANGEROUS;
    } else if (res->score >= 25) {
        res->verdict = VERDICT_SUSPICIOUS;
    } else {
        res->verdict = VERDICT_SAFE;
    }
}
