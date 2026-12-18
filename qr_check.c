#include "scanner.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zbar.h>

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wtype-limits"
#endif

#define STB_IMAGE_IMPLEMENTATION
#define STBI_ONLY_PNG
#define STBI_ONLY_JPEG
#define STBI_ONLY_BMP
#define STBI_ONLY_PNM
#define STBI_NO_HDR
#define STBI_NO_LINEAR
#include <stb/stb_image.h>

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

#define MAX_IMAGE_BYTES (5u * 1024u * 1024u)
#define MAX_IMAGE_DIM   4096

static uint8_t *load_file_bounded(const char *path, size_t *out_len, char *err, size_t err_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        snprintf(err, err_len, "Cannot open '%s': %s", path, strerror(errno));
        return NULL;
    }

    size_t cap = 65536, total = 0;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        fclose(fp);
        safe_copy(err, "Out of memory", err_len);
        return NULL;
    }

    while (1) {
        if (total == cap) {
            if (cap >= MAX_IMAGE_BYTES) {
                uint8_t extra = 0;
                if (fread(&extra, 1, 1, fp) == 1) {
                    free(buf);
                    fclose(fp);
                    safe_copy(err, "Image file exceeds 5 MB safety limit", err_len);
                    return NULL;
                }
                break;
            }
            size_t next_cap = cap * 2;
            if (next_cap > MAX_IMAGE_BYTES) next_cap = MAX_IMAGE_BYTES;
            uint8_t *nb = realloc(buf, next_cap);
            if (!nb) {
                free(buf);
                fclose(fp);
                safe_copy(err, "Out of memory", err_len);
                return NULL;
            }
            buf = nb;
            cap = next_cap;
        }
        size_t n = fread(buf + total, 1, cap - total, fp);
        if (n == 0) break;
        total += n;
    }
    fclose(fp);

    if (total == 0) {
        free(buf);
        safe_copy(err, "Image file is empty", err_len);
        return NULL;
    }
    *out_len = total;
    return buf;
}

bool decode_qr_image(const char *image_path, char *out_payload, size_t out_len,
                     char *err_out, size_t err_len) {
    if (!out_payload || out_len == 0) return false;
    out_payload[0] = '\0';
    if (err_out && err_len > 0) err_out[0] = '\0';

    if (!image_path || image_path[0] == '\0') {
        safe_copy(err_out, "No image path provided", err_len);
        return false;
    }

    size_t file_len = 0;
    uint8_t *file_buf = load_file_bounded(image_path, &file_len, err_out, err_len);
    if (!file_buf) return false;

    int w = 0, h = 0, comp = 0;
    if (!stbi_info_from_memory(file_buf, (int)file_len, &w, &h, &comp) ||
        w <= 0 || h <= 0 || w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM) {
        free(file_buf);
        safe_copy(err_out, "Unsupported, corrupt, or oversized image", err_len);
        return false;
    }

    int dummy = 0;
    uint8_t *gray = stbi_load_from_memory(file_buf, (int)file_len, &w, &h, &dummy, 1);
    free(file_buf);
    if (!gray) {
        safe_copy(err_out, "Failed to decode image pixels", err_len);
        return false;
    }

    zbar_image_scanner_t *scanner = zbar_image_scanner_create();
    zbar_image_t *image = zbar_image_create();
    if (!scanner || !image) {
        if (image) zbar_image_destroy(image);
        if (scanner) zbar_image_scanner_destroy(scanner);
        stbi_image_free(gray);
        safe_copy(err_out, "Failed to initialize QR scanner", err_len);
        return false;
    }

    zbar_image_scanner_set_config(scanner, ZBAR_NONE, ZBAR_CFG_ENABLE, 0);
    zbar_image_scanner_set_config(scanner, ZBAR_QRCODE, ZBAR_CFG_ENABLE, 1);

    zbar_image_set_format(image, zbar_fourcc('Y', '8', '0', '0'));
    zbar_image_set_size(image, (unsigned int)w, (unsigned int)h);
    zbar_image_set_data(image, gray, (unsigned long)w * (unsigned long)h, NULL);

    int found = zbar_scan_image(scanner, image);
    if (found <= 0) {
        zbar_image_destroy(image);
        zbar_image_scanner_destroy(scanner);
        stbi_image_free(gray);
        safe_copy(err_out, "No QR code detected in this image", err_len);
        return false;
    }

    bool decoded = false;
    const zbar_symbol_t *sym = zbar_image_first_symbol(image);
    for (; sym; sym = zbar_symbol_next(sym)) {
        if (zbar_symbol_get_type(sym) != ZBAR_QRCODE) {
            continue;
        }
        const char *data = zbar_symbol_get_data(sym);
        unsigned int dlen = zbar_symbol_get_data_length(sym);
        if (!data || dlen == 0) {
            continue;
        }
        size_t copy_len = (size_t)dlen;
        if (copy_len >= out_len) copy_len = out_len - 1;
        for (size_t i = 0; i < copy_len; ++i) {
            out_payload[i] = (data[i] == '\0') ? ' ' : data[i];
        }
        out_payload[copy_len] = '\0';
        trim_str(out_payload);
        if (out_payload[0] != '\0') {
            decoded = true;
            break;
        }
    }

    zbar_image_destroy(image);
    zbar_image_scanner_destroy(scanner);
    stbi_image_free(gray);

    if (!decoded) {
        safe_copy(err_out, "Could not extract text payload from QR code", err_len);
        return false;
    }
    return true;
}
