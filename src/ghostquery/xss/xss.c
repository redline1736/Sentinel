#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <ctype.h>
#include <stdlib.h>
#include <fcntl.h>
#include <dirent.h>
#include <signal.h>
#include <pthread.h>

#include "../../util/util.h"
#include "../../prox/prox.h"
#include "../../chrome/chrome.h"
#include "../../http/http.h"
#include "../../global.h"

#define MAX_URL_LEN     32768
#define MAX_PAYLOAD_LEN 32768
#define CURL_TIMEOUT         10L
#define CURL_CONNECT_TIMEOUT 5L

/* One thread, one chrome port. */
#define CHROME_PORT 9222

/* Pacing defaults. Override per run via the environment:
 *     SENTINEL_XSS_DELAY_MS         spacing between param probes (0 = off)
 *     SENTINEL_XSS_PAYLOAD_DELAY_MS spacing between payload navigations (0 = off)
 */
#define XSS_DELAY_DEFAULT_MS         200
#define XSS_PAYLOAD_DELAY_DEFAULT_MS   0


/* ============================================================================
 * Pacing / rate-limit helpers
 *
 * Historically the only "delay" in the XSS pipeline was Chrome round-trip
 * latency: find_param_reflecting() fired every param probe back to back and
 * the payload loop navigated twice per payload. That felt slow AND bursted
 * the target. These helpers give real, tunable spacing.
 * ============================================================================ */

static int env_delay_ms(const char *name, int dflt) {
    const char *v = getenv(name);
    if (!v || !*v) return dflt;

    char *end = NULL;
    long parsed = strtol(v, &end, 10);
    if (!end || *end != '\0' || parsed < 0 || parsed > 60000) {
        fprintf(stderr, "[pacing] ignoring bad %s='%s' (want 0..60000)\n", name, v);
        return dflt;
    }
    return (int)parsed;
}

static void pace_ms(int ms) {
    if (ms > 0) usleep((useconds_t)ms * 1000);
}


/* ============================================================================
 * Safe Path Utilities
 * ============================================================================ */

static int is_safe_path(const char *path) {
    if (!path || *path == '\0') return 0;
    if (path[0] == '/')         return 0;
    if (strstr(path, ".."))     return 0;
    if (path[0] == '.')         return 0;
    return 1;
}

static int create_unique_filename(char *dst, size_t dstsz, const char *prefix) {
    struct timespec ts;
    static unsigned int counter = 0;
    unsigned int my_counter = __sync_fetch_and_add(&counter, 1);

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        time_t t = time(NULL);
        return snprintf(dst, dstsz, "%s_%d_%ld_%u.txt",
                        prefix, getpid(), (long)t, my_counter);
    }
    return snprintf(dst, dstsz, "%s_%d_%ld_%ld_%u.txt",
                    prefix, getpid(), (long)ts.tv_sec, (long)ts.tv_nsec, my_counter);
}

static FILE *safe_fopen_exclusive(const char *filename, const char *mode) {
    if (!is_safe_path(filename)) { errno = EPERM; return NULL; }
    int fd = open(filename, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return NULL;
    FILE *fp = fdopen(fd, mode);
    if (!fp) { close(fd); unlink(filename); return NULL; }
    return fp;
}

static int safe_remove(const char *filename) {
    if (!is_safe_path(filename)) return -1;
    return remove(filename);
}

/* ============================================================================
 * String Utilities
 * ============================================================================ */

static void strip_newline(char *s) {
    if (!s) return;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r'))
        s[--len] = '\0';
}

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

static int ensure_directory(const char *path) {
    if (!path) return -1;

    struct stat st;
    if (stat(path, &st) == 0)
        return S_ISDIR(st.st_mode) ? 0 : (errno = ENOTDIR, -1);

    char tmp[512];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) { errno = ENAMETOOLONG; return -1; }
    memcpy(tmp, path, len + 1);

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

/* ============================================================================
 * Encoding detection
 * ============================================================================ */

static int looks_url_encoded(const char *p) {
    if (!p || !*p) return 0;

    int has_escape = 0;
    for (const char *s = p; *s; s++) {
        if (*s == '%' &&
            isxdigit((unsigned char)s[1]) &&
            isxdigit((unsigned char)s[2])) {
            has_escape = 1;
            s += 2;
            continue;
        }
        if (*s == '<' || *s == '>' || *s == '"' || *s == '\'' ||
            *s == ' ' || *s == '&')
            return 0;
    }
    return has_escape;
}

/* ============================================================================
 * Libcurl Write Callback + HTTP sender (used by find_param_reflecting)
 * ============================================================================ */

static size_t write_file(void *ptr, size_t size, size_t nmemb, void *stream) {
    return fwrite(ptr, size, nmemb, (FILE *)stream);
}

static int gq_http_send(request *r, const char *url) {
    CURL       *curl;
    CURLcode    result;
    FILE       *fp;
    char        filename[buf_small];
    const char *proxy = NULL;
    long        http_code = 0;

    if (!r || !url) {
        fprintf(stderr, "gq_http_send: invalid arguments\n");
        return 0;
    }

    r->code = -1;

    if (!r->filename) {
        r->filename = malloc(buf_small);
        if (!r->filename) {
            fprintf(stderr, "gq_http_send: out of memory\n");
            return 0;
        }
    }
    r->filename[0] = '\0';

    if (g.proxy) {
        proxy = proxy_get_socks();
        if (!proxy)
            fprintf(stderr, "gq_http_send: no proxy available — sending direct\n");
    }

    if (create_unique_filename(filename, sizeof(filename), "curl") <= 0) {
        fprintf(stderr, "gq_http_send: failed to create filename\n");
        return 0;
    }

    fp = safe_fopen_exclusive(filename, "wb");
    if (!fp) { perror("gq_http_send: fopen"); return 0; }

    snprintf(r->filename, buf_small, "%s", filename);

    curl = curl_easy_init();
    if (!curl) {
        fclose(fp);
        safe_remove(filename);
        r->filename[0] = '\0';
        fprintf(stderr, "gq_http_send: curl_easy_init failed\n");
        return 0;
    }

    if (proxy) curl_easy_setopt(curl, CURLOPT_PROXY, proxy);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_file);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, fp);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, CURL_TIMEOUT);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, CURL_CONNECT_TIMEOUT);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "ghostquery/1.0");
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);

    result = curl_easy_perform(curl);
    fclose(fp);

    if (result == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        r->code = (int)http_code;
    } else {
        safe_remove(filename);
        r->filename[0] = '\0';
    }

    curl_easy_cleanup(curl);
    return result == CURLE_OK ? 1 : 0;
}

/* ============================================================================
 * Read whole file into heap buffer
 * ============================================================================ */

static char *slurp_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;

    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);

    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); return NULL; }

    size_t rd = fread(buf, 1, (size_t)sz, fp);
    buf[rd] = '\0';
    fclose(fp);

    if (out_len) *out_len = rd;
    return buf;
}

/* ============================================================================
 * Line loaders
 * ============================================================================ */

static char **load_lines(const char *path, int *out_n) {
    *out_n = 0;

    FILE *fp = fopen(path, "r");
    if (!fp) return NULL;

    char  **lines = NULL;
    int     n = 0;
    char    buf[MAX_PAYLOAD_LEN];

    while (fgets(buf, sizeof(buf), fp)) {
        strip_newline(buf);
        if (!buf[0] || buf[0] == '#') continue;

        char *dup = strdup(buf);
        if (!dup) break;

        char **tmp = realloc(lines, sizeof(char *) * (n + 1));
        if (!tmp) { free(dup); break; }

        lines = tmp;
        lines[n++] = dup;
    }
    fclose(fp);

    *out_n = n;
    return lines;
}

static void free_lines(char **lines, int n) {
    if (!lines) return;
    for (int i = 0; i < n; i++) free(lines[i]);
    free(lines);
}

/* ============================================================================
 * Find Reflecting Parameters (HTTP pre-pass)
 *
 * Pacing: sleeps between probes only (never before the first or after the
 * last), and backs off once if the target answers 429/503.
 * ============================================================================ */

int find_param_reflecting(char *url, char *path) {
    int   nparams = 0, i = 0;
    char  full_url[MAX_URL_LEN];
    request *r;
    FILE *fptr;

    char param_file[buf_large];
    char output_file[buf_xxxlarge];
    const char *output_dir = "ghostquery/xss";

    data_path("ghostquery/params.txt", param_file, sizeof(param_file));
    snprintf(output_file, sizeof(output_file), "%s/valid_params.txt", path);

    if (!url) { fprintf(stderr, "find_param_reflecting: url is NULL\n"); return 1; }

    if (ensure_directory(output_dir) != 0) {
        fprintf(stderr, "find_param_reflecting: failed to create %s\n", output_dir);
        return 1;
    }
    if (ensure_directory(path) != 0) {
        fprintf(stderr, "find_param_reflecting: failed to create %s\n", path);
        return 1;
    }

    int total = line_count(param_file);
    if (total <= 0) {
        fprintf(stderr, "find_param_reflecting: %s is empty or missing\n", param_file);
        return 1;
    }

    char **params = load_lines(param_file, &nparams);
    if (nparams <= 0) {
        fprintf(stderr, "find_param_reflecting: cannot load %s\n", param_file);
        free_lines(params, nparams);
        return 1;
    }

    r = calloc((size_t)(total + 1), sizeof(request));
    if (!r) {
        fprintf(stderr, "find_param_reflecting: calloc failed\n");
        free_lines(params, nparams);
        return 1;
    }

    fptr = fopen(output_file, "w");
    if (!fptr) {
        fprintf(stderr, "find_param_reflecting: cannot open %s\n", output_file);
        free(r);
        free_lines(params, nparams);
        return 1;
    }

    const int delay_ms = env_delay_ms("SENTINEL_XSS_DELAY_MS", XSS_DELAY_DEFAULT_MS);

    printf("[find_param_reflecting] probing %d params against %s\n", nparams, url);
    printf("[find_param_reflecting] pacing: %d ms between requests%s\n",
           delay_ms, delay_ms == 0 ? " (disabled)" : "");

    for (i = 0; i < nparams; i++) {
        /* Pace between probes, not after the last one. */
        if (i > 0) pace_ms(delay_ms);

        if (!build_param_url(full_url, sizeof(full_url), url, params[i], "asdasda")) {
            fprintf(stderr, "[find_param_reflecting] URL too long for '%s'\n", params[i]);
            continue;
        }

        request *cur = &r[i];

        int sent = gq_http_send(cur, full_url);

        /* Adaptive backoff: believe the target the first time it says
         * "slow down". One retry only, so a hostile 429 can't stall us. */
        if (sent && (cur->code == 429 || cur->code == 503)) {
            int backoff = delay_ms > 0 ? delay_ms * 4 : 800;

            printf("[find_param_reflecting] %s -> HTTP %d, backing off %d ms\n",
                   params[i], cur->code, backoff);

            if (cur->filename[0]) {
                safe_remove(cur->filename);
                cur->filename[0] = '\0';
            }
            pace_ms(backoff);
            sent = gq_http_send(cur, full_url);
        }

        if (sent) {
            if (cur->code >= 200 && cur->code < 400 && cur->filename[0]) {
                size_t blen = 0;
                char *body = slurp_file(cur->filename, &blen);

                if (body) {
                    if (strstr(body, "asdasda")) {
                        fprintf(fptr, "%s\n", params[i]);
                        fflush(fptr);
                        printf("[find_param_reflecting] REFLECTS: %s (HTTP %d, %zu bytes)\n",
                               params[i], cur->code, blen);
                    } else {
                        printf("[find_param_reflecting] no reflection: %s (HTTP %d)\n",
                               params[i], cur->code);
                    }
                    free(body);
                }
            } else {
                printf("[find_param_reflecting] %s -> HTTP %d (skipped)\n",
                       params[i], cur->code);
            }
        } else {
            printf("[find_param_reflecting] %s -> request failed\n", params[i]);
        }

        if (cur->filename[0]) {
            safe_remove(cur->filename);
            cur->filename[0] = '\0';
        }
    }

    fclose(fptr);

    for (i = 0; i <= total; i++)
        free(r[i].filename);
    free(r);

    free_lines(params, nparams);

    printf("find_param_reflecting: results written to %s\n", output_file);
    return 0;
}

/* ============================================================================
 * XSS scan — ONE thread, ONE chrome on port 9222
 * ============================================================================ */

static void xss_scan(const char *tag, char *url, char *path,
                     const char *payload_file, const char *out_file_name)
{
    if (!url || !path) { fprintf(stderr, "[%s] invalid args\n", tag); return; }

    char param_file[buf_xxxlarge];
    char out_path[buf_xxxlarge];

    snprintf(param_file, sizeof(param_file), "%s/valid_params.txt", path);
    snprintf(out_path,   sizeof(out_path),   "%s/%s", path, out_file_name);

    if (ensure_directory(path) != 0) {
        fprintf(stderr, "[%s] failed to create %s\n", tag, path);
        return;
    }

    int   nparams   = 0;
    int   npayloads = 0;
    char **params   = load_lines(param_file,   &nparams);
    char **payloads = load_lines(payload_file, &npayloads);

    if (nparams <= 0 || npayloads <= 0) {
        fprintf(stderr, "[%s] %s (%d) or %s (%d) empty/missing\n",
                tag, payload_file, npayloads, param_file, nparams);
        free_lines(payloads, npayloads);
        free_lines(params,   nparams);
        return;
    }

    char **escaped     = calloc((size_t)npayloads, sizeof(char *));
    int   *event_types = calloc((size_t)npayloads, sizeof(int));
    int   *preencoded  = calloc((size_t)npayloads, sizeof(int));

    if (!escaped || !event_types || !preencoded) {
        fprintf(stderr, "[%s] calloc failed\n", tag);
        free(escaped); free(event_types); free(preencoded);
        free_lines(payloads, npayloads);
        free_lines(params,   nparams);
        return;
    }

    for (int k = 0; k < npayloads; k++) {
        if (looks_url_encoded(payloads[k])) {
            escaped[k]    = strdup(payloads[k]);
            preencoded[k] = 1;
        } else {
            escaped[k]    = curl_easy_escape(NULL, payloads[k], 0);
            preencoded[k] = 0;
        }
        event_types[k] = detect_payload_event_type(payloads[k]);
    }

    FILE *found = fopen(out_path, "w");
    if (!found) {
        fprintf(stderr, "[%s] cannot write %s\n", tag, out_path);
        goto cleanup_escaped;
    }

    /* --- one chrome, one port --- */
    chrome c;
    memset(&c, 0, sizeof(c));

    printf("[%s] Initializing Chrome (port %d)...\n", tag, CHROME_PORT);
    if (init_chrome(&c, CHROME_PORT) != 0) {
        printf("[%s] Chrome init FAILED — aborting scan\n", tag);
        fclose(found);
        goto cleanup_escaped;
    }
    printf("[%s] Chrome initialized\n", tag);

    const int payload_delay_ms =
        env_delay_ms("SENTINEL_XSS_PAYLOAD_DELAY_MS", XSS_PAYLOAD_DELAY_DEFAULT_MS);

    /* --- main scan loop --- */
    int total_tested = 0, total_confirmed = 0;
    char full_url[MAX_URL_LEN];

    printf("[%s] %d reflecting param(s) x %d payload(s) = %d requests\n",
           tag, nparams, npayloads, nparams * npayloads);

    for (int pi = 0; pi < nparams; pi++) {
        const char *param = params[pi];

        for (int k = 0; k < npayloads; k++) {
            if (!escaped[k]) continue;

            if (!build_param_url(full_url, sizeof(full_url),
                                 url, param, escaped[k]))
                continue;

            /* Optional spacing between navigations, for targets that
             * throttle the headless browser too. Off by default. */
            if (total_tested > 0) pace_ms(payload_delay_ms);

            int event_type = event_types[k];
            int confirmed  = 0;

            /* One navigation. detect_xss() already runs the full
             * dialog -> marker -> dismiss -> event-dispatch ladder, so a
             * second navigate to the identical URL mostly duplicated work. */
            if (navigate_to(&c, full_url) == 0) {
                usleep(60000);
                if (detect_xss(&c, 10, event_type) == 0)
                    confirmed = 1;

                /* Interaction payloads (onclick/onmouseover/...) only fire
                 * after synthetic events, which can race the first paint.
                 * Those, and only those, get one extra navigation. */
                if (!confirmed && event_type != XSS_INTERACT_NONE) {
                    if (navigate_to(&c, full_url) == 0) {
                        usleep(120000);
                        if (detect_xss(&c, 10, event_type) == 0)
                            confirmed = 1;
                    }
                }
            }

            total_tested++;
            if (confirmed) {
                total_confirmed++;
                const char *kind = preencoded[k] ? "URL-ENC" : "RAW";
                fprintf(found, "[%s] %s -> %s\n", kind, param, payloads[k]);
                fflush(found);
                printf("[%s] *** CONFIRMED [%s]: %s=%s ***\n",
                       tag, kind, param, payloads[k]);
            }
        }
    }

    close_chrome(&c);
    fclose(found);

    printf("[%s] Done. Tested %d, confirmed %d. Results: %s\n",
           tag, total_tested, total_confirmed, out_path);

cleanup_escaped:
    for (int k = 0; k < npayloads; k++)
        if (escaped[k]) free(escaped[k]);
    free(escaped);
    free(event_types);
    free(preencoded);
    free_lines(payloads, npayloads);
    free_lines(params,   nparams);
}

void xss_custom(char *url, char *path) {
    char wordlist[buf_large];
    char cand[buf_large];

    if (!g.fast){
        data_path("ghostquery/xss/custom.txt", cand, sizeof(cand));
    } else {
        data_path("ghostquery/xss/new.txt", cand, sizeof(cand));
    }
    if (access(cand, F_OK) != 0)
        return;

    snprintf(wordlist, sizeof(wordlist), "%s", cand);

    xss_scan("xss_custom", url, path, wordlist, "xss.txt");
}

/* ============================================================================
 * Mirror findings into report_dir
 * ============================================================================ */
int file_exists(const char *filename) {
    return access(filename, F_OK) == 0;
}

int xss_run(char *url, char *path, char *hostdir) {
    if (!url || !path) {
        fprintf(stderr, "xss_run: invalid arguments\n");
        return 1;
    }

    printf("[xss_run] Finding reflecting parameters...\n");
    if (find_param_reflecting(url, path) != 0)
        fprintf(stderr, "warning: find_param_reflecting failed\n");

    printf("[xss_run] Running custom payload scan...\n");
    xss_custom(url, path);

    if (g.sitescan) {
        char reconix_path[buf_xxlarge];
        snprintf(reconix_path, sizeof(reconix_path), "%s/reconix.txt", hostdir);
        char *sf_args[] = {"/usr/bin/sentinel/ghostquery/xss/xss.py", "target", url,
                           "output_dir", path, "--reconix", reconix_path, NULL};
        int rc = run_tool(sf_args);
        if (rc != 0) printf("[!] xss.py failed with code %d\n", rc);
    } else if (g.urlscan && !g.sitescan) {
        /* no sitescan -> no reconix.txt; let xss.py scan the raw target URL */
        char *sf_args[] = {"/usr/bin/sentinel/ghostquery/xss/xss.py", "target", url,
                           "output_dir", path, NULL};
        int rc = run_tool(sf_args);
        if (rc != 0) printf("[!] xss.py failed with code %d\n", rc);
    }
    printf("[xss_run] XSS scanning complete.\n");
    return 0;
}

/* ============================================================================
 * nuclei — unchanged
 * ============================================================================ */

int nuclei_run(char *url, char *path) {
    if (!url || !path) {
        fprintf(stderr, "[nuclei_run] invalid arguments\n");
        return 1;
    }

    char param_file[buf_xxxlarge];
    char targets_path[buf_xxxlarge];
    char nuclei_out[buf_xxxlarge];
    char nuclei_merged[buf_xxxlarge];
    char fallback_wl[buf_large];

    if (snprintf(param_file, sizeof(param_file),
                 "%s/valid_params.txt", path) >= (int)sizeof(param_file) ||
        snprintf(targets_path, sizeof(targets_path),
                 "%s/nuclei_param_targets.txt", path) >= (int)sizeof(targets_path) ||
        snprintf(nuclei_out, sizeof(nuclei_out),
                 "%s/nuclei_params.txt", path) >= (int)sizeof(nuclei_out) ||
        snprintf(nuclei_merged, sizeof(nuclei_merged),
                 "%s/nuclei.txt", path) >= (int)sizeof(nuclei_merged)) {
        fprintf(stderr, "[nuclei_run] path too long\n");
        return 1;
    }

    FILE *tl = fopen(targets_path, "w");
    if (!tl) { fprintf(stderr, "[nuclei_run] cannot write %s\n", targets_path); return 1; }

    char param[buf_medium];
    int  ntargets = 0;

    FILE *fp = fopen(param_file, "r");
    if (fp) {
        while (fgets(param, sizeof(param), fp)) {
            size_t l = strlen(param);
            while (l && (param[l - 1] == '\n' || param[l - 1] == '\r'))
                param[--l] = '\0';
            if (l == 0 || param[0] == '#') continue;

            fprintf(tl, "%s%c%s=test\n",
                    url, strchr(url, '?') ? '&' : '?', param);
            ntargets++;
        }
        fclose(fp);
    } else {
        printf("[nuclei_run] %s not found — will use fallback wordlist\n", param_file);
    }

    if (ntargets == 0) {
        printf("[nuclei_run] no reflecting params — falling back to params.txt\n");
        data_path("ghostquery/params.txt", fallback_wl, sizeof(fallback_wl));

        FILE *wf = fopen(fallback_wl, "r");
        if (!wf) {
            fprintf(stderr, "[nuclei_run] fallback wordlist missing (%s)\n", fallback_wl);
            fclose(tl);
            return 1;
        }

        char wparam[buf_medium];
        while (fgets(wparam, sizeof(wparam), wf)) {
            size_t l = strlen(wparam);
            while (l && (wparam[l - 1] == '\n' || wparam[l - 1] == '\r'))
                wparam[--l] = '\0';
            if (l == 0 || wparam[0] == '#') continue;

            fprintf(tl, "%s%c%s=test\n",
                    url, strchr(url, '?') ? '&' : '?', wparam);
            ntargets++;
        }
        fclose(wf);
    }
    fclose(tl);

    if (ntargets == 0) {
        printf("[nuclei_run] nothing to test\n");
        return 0;
    }

    printf("[nuclei_run] running nuclei on %d param URLs\n", ntargets);

    char *nuclei_args[] = {
        "nuclei",
        "-l", targets_path,
        "-o", nuclei_out,
        "-silent",
        "-tags", "xss,sqli,ssrf,lfi,rce,redirect,injection,open-redirect,cve,exposure,token,misconfig,graphql",
        "-severity", "critical,high,medium,low,info",
        "-type", "http",
        "-etags", "dos,intrusive",
        "-c", "50",
        "-rl", "150",                  /* rate limit: requests/sec, be kind to the target */
        "-bs", "25",                   /* bulk size for host-level templates */
        "-timeout", "5",
        "-retries", "1",
        "-max-host-error", "10",       /* skip host after 10 consecutive errors */
        "-stats",                      /* progress stats */
        "-ni",                         /* disable info-generating non-template errors (less noise) */
        "-dast",
        NULL
    };

    int rc = run_tool(nuclei_args);
    if (rc != 0)
        printf("[!] nuclei failed on %s with code %d\n", url, rc);

    FILE *in  = fopen(nuclei_out, "r");
    FILE *out = fopen(nuclei_merged, "a");
    if (in && out) {
        char line[buf_xxxlarge];
        while (fgets(line, sizeof(line), in))
            fputs(line, out);
    }
    if (in)  fclose(in);
    if (out) fclose(out);

    return 0;
}