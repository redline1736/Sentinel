#include <ctype.h>

#include "../../chrome/chrome.h"
#include "../../util/util.h"
#include "../../prox/prox.h"
#include "../../http/http.h"
#include "../../global.h"
#include "lfi.h"

#define PARAM_FILE     "/usr/share/sentinel/file/LFI/param.txt
#define PAYLOAD_FILE     "/usr/share/sentinel/file/LFI/payload.txt"




static int build_param_url(char *dst, size_t dstsz,
                           const char *url, const char *param, const char *value) {
    if (!dst || !url || !param || !value) return 0;

    const char *frag    = strchr(url, '#');
    size_t      url_len = frag ? (size_t)(frag - url) : strlen(url);
    const char *q       = memchr(url, '?', url_len);

    const char *hit     = NULL;
    const char *seg_end = NULL;
    if (q) {
        size_t plen = strlen(param);
        const char *p   = q + 1;
        const char *end = url + url_len;
        while (p < end) {
            const char *amp = memchr(p, '&', (size_t)(end - p));
            const char *e   = amp ? amp : end;
            if ((size_t)(e - p) > plen && p[plen] == '=' &&
                strncmp(p, param, plen) == 0) {
                hit = p; seg_end = e; break;
            }
            p = amp ? amp + 1 : end;
        }
    }

    int n;
    if (hit) {
        n = snprintf(dst, dstsz, "%.*s%s=%s%s",
                     (int)(hit - url), url, param, value, seg_end);
    } else {
        const char *sep = q ? "&" : "?";
        n = snprintf(dst, dstsz, "%.*s%s%s=%s%s",
                     (int)url_len, url, sep, param, value,
                     frag ? frag : "");
    }
    if (n < 0 || (size_t)n >= dstsz) {
        fprintf(stderr, "[gq] URL too long for param '%s' (needed %d, had %zu)\n",
                param, n, dstsz);
        return 0;
    }
    return 1;
}


int run_localfileinclusion(const char *url, char *path) {
    if (!url || !path) {
        fprintf(stderr, "[localfileincl] invalid arguments\n");
        return 1;
    }

    char param_file[buf_xxxlarge], out_file[buf_xxxlarge]; payload_file[buf_xxxlarge];
    snprintf(param_file, sizeof(param_file), "%s/valid_params.txt", path);
    snprintf(payload_file, sizeof(payload_file), "%s/valid_payloads.txt", path);
    snprintf(out_file,   sizeof(out_file),   "%s/localfileincl.txt", path);

    int nparams = line_count_quick(param_file);
    if (nparams <= 0) {
        fprintf(stderr, "[localfileincl] %s is empty or missing\n", param_file);
        return 1;
    }

    FILE *pf = fopen(param_file, "r");
    if (!pf) {
        fprintf(stderr, "[localfileincl] cannot read %s\n", param_file);
        return 1;
    }

    FILE *out = fopen(out_file, "a");
    if (!out) {
        fprintf(stderr, "[localfileincl] cannot write %s\n", out_file);
        fclose(pf);
        return 1;
    }

    char param[2048];
    while (fgets(param, sizeof(param), pf)) {
        strip_nl(param);
        if (param[0] == '\0' || param[0] == '#') continue;

        char full_url[MAX_URL_LEN];
        int length = line(PARAM_FILE);
        FILE *fp = fopen(PARAM_FILE, "r");
        for (int i = 0; i < length; i++) {
            // Process each payload
            int l = line(PAYLOAD_FILE);
            for (int j = 0; j < l; j++) {
                char payload[2048];
                if (!read_line(PAYLOAD_FILE, j, payload, sizeof(payload))) {
                    continue;
                }
                strip_nl(payload);

                if (!build_param_url(full_url, sizeof(full_url),
                                     url, param, payload)) {
                    continue;
                }

                char response[8192];
                int status = http_get(full_url, response, sizeof(response));
                if (status == 200 && strstr(response, "root:") != NULL) {
                    fprintf(out, "%s -> %s\n", param, payload);
                    fflush(out);
                    printf("[localfileincl] *** CONFIRMED %s=%s ***\n", param, payload);
                } else {
                    printf("[localfileincl] no inclusion: %s=%s\n", param, payload);
                }
            }
        }
        
    }

    fclose(pf);
    fclose(out);

    printf("[localfileincl] Done. Results: %s\n", out_file);
    return 0;
}