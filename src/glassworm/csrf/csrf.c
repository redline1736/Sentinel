#include "csrf.h"
#include "../../global.h"
#include "../../util/util.h"

#include <ctype.h>
#include <sys/wait.h>


static const char *CSRF_COOKIE_NAMES[] = {
    "XSRF-TOKEN", "csrftoken", "_csrf", "csrf_token",
    "CSRF-TOKEN", "X-CSRF-TOKEN", "XSRF_TOKEN", NULL
};

static const char *CSRF_META_NAMES[] = {
    "csrf-token", "csrf-param", "_csrf", "_csrf_header",
    "xsrf-token", "csrf_token", NULL
};

static const char *CSRF_FORM_FIELDS[] = {
    "csrf_token", "_csrf", "_token", "authenticity_token",
    "__RequestVerificationToken", "csrfmiddlewaretoken",
    "X-CSRF-Token", "_csrf_token", NULL
};

static const char *CSRF_ERROR_PHRASES[] = {
    "CSRF token missing", "CSRF verification failed",
    "CSRF token mismatch", "Invalid CSRF token",
    "Invalid authenticity token", "Can't verify CSRF token authenticity",
    "RequestVerificationToken", "Anti-forgery token",
    "anti-forgery", "_csrf token required",
    "csrf token", "CSRF", NULL
};

/* ============================================================
 * Shell quoting + curl runner capturing status + headers.
 * ============================================================ */

static void sh_quote(const char *in, char *out, size_t outsz) {
    size_t o = 0;
    if (outsz < 3) { if (outsz) out[0] = '\0'; return; }
    out[o++] = '\'';
    for (const char *p = in; *p && o + 5 < outsz; p++) {
        if (*p == '\'') {
            out[o++] = '\''; out[o++] = '\\'; out[o++] = '\'';
            out[o++] = '\'';
        } else {
            out[o++] = *p;
        }
    }
    out[o++] = '\'';
    out[o]   = '\0';
}

typedef struct {
    long   code;                        /* final HTTP status */
    char   url[buf_xxlarge];            /* effective URL after redirects */
    int    ok;                          /* 1 = curl exited 0 */
} curl_result;

/* Helper: build " -X <method>" plus optional " -d @<quoted file>" into dst. */
static void build_method_opts(const char *method, const char *postfile,
                              char *dst, size_t dstsz) {
    dst[0] = '\0';
    if (method) {
        char qm[buf_small];
        sh_quote(method, qm, sizeof(qm));
        int n = snprintf(dst, dstsz, " -X %s", qm);
        if (n < 0 || (size_t)n >= dstsz) { dst[0] = '\0'; return; }
    }
    if (postfile) {
        char qp[buf_xxxlarge];
        sh_quote(postfile, qp, sizeof(qp));
        size_t cur = strlen(dst);
        int n = snprintf(dst + cur, dstsz - cur, " -d @%s", qp);
        if (n < 0 || (size_t)n >= dstsz - cur) dst[cur] = '\0';
    }
}

/* Run curl. If method == NULL, do GET; else -X <method> (with the method
 * omitted for POST-with-body so redirects follow curl's default semantics).
 * If postfile != NULL, send that file as the body (-d @file).
 * Always: follow redirects, body -> bodyfile, headers -> hdrfile,
 * cookie jar at jarfile. Returns 1 on success. */
static int run_curl(const char *url,
                    const char *method,
                    const char *postfile,
                    const char *bodyfile,
                    const char *hdrfile,
                    const char *jarfile,
                    curl_result *out) {
    if (!url || !bodyfile || !out) return 0;
    memset(out, 0, sizeof(*out));

    char qurl[buf_xxxlarge], qbody[buf_xxxlarge], qhdr[buf_xxxlarge];
    char qjar[buf_xxxlarge];
    sh_quote(url,      qurl,  sizeof(qurl));
    sh_quote(bodyfile, qbody, sizeof(qbody));
    sh_quote(hdrfile ? hdrfile : "/dev/null", qhdr, sizeof(qhdr));
    sh_quote(jarfile ? jarfile : "/dev/null", qjar, sizeof(qjar));

    /* Build "-X <method>" and/or " -d @<file>" separately so the main
     * format string's argument count can never drift. */
    char mopts[buf_xxxlarge + buf_small];
    build_method_opts(method, postfile, mopts, sizeof(mopts));

    char cmd[16384];
    int need = snprintf(cmd, sizeof(cmd),
             "curl -sS -L --max-time 30 --connect-timeout 10 "
             "-A 'Sentinel-scan/1.0' "
             "-c %s -b %s "
             "-D %s -o %s "
             "-w '%%{http_code}\\n%%{url_effective}' "
             "%s "
             "%s",
             qjar, qjar, qhdr, qbody, mopts, qurl);
    if (need < 0 || (size_t)need >= sizeof(cmd)) {
        fprintf(stderr, "[-] csrf: command truncated, url too long\n");
        return 0;
    }

    FILE *pipe = popen(cmd, "r");
    if (!pipe) {
        fprintf(stderr, "[-] csrf: popen failed: %s\n", strerror(errno));
        return 0;
    }

    char buf[buf_xxxlarge] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, pipe);
    buf[n] = '\0';

    int status = pclose(pipe);
    if (status == -1 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "[-] csrf: curl failed (exit %d) for %s\n",
                WIFEXITED(status) ? WEXITSTATUS(status) : -1, url);
        return 0;
    }

    /* First line = status code, rest = effective URL */
    char *nl = strchr(buf, '\n');
    if (!nl) return 0;
    *nl = '\0';
    long code = strtol(buf, NULL, 10);
    if (code < 100 || code > 599) {
        fprintf(stderr, "[-] csrf: implausible HTTP status %ld for %s\n",
                code, url);
        return 0;
    }
    out->code = code;
    snprintf(out->url, sizeof(out->url), "%s", nl + 1);
    out->ok = 1;
    return 1;
}

/* ============================================================
 * Small parsers: extract a token value near a name.
 * ============================================================ */

static const char *ci_strstr(const char *hay, const char *needle) {
    size_t nl = strlen(needle);
    if (!nl) return hay;
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, nl) == 0) return p;
    }
    return NULL;
}

/* Copy [start, end) into out verbatim, collapsing whitespace runs,
 * max outsz-1 bytes. Does NOT strip quotes/brackets from the interior —
 * callers strip only the delimiting quote they already know about. */
static size_t copy_trimmed(const char *start, const char *end,
                           char *out, size_t outsz) {
    size_t o = 0;
    int prev_space = 1;
    for (const char *p = start; p < end && o + 1 < outsz; p++) {
        unsigned char c = (unsigned char)*p;
        if (isspace(c)) {
            if (!prev_space) { out[o++] = ' '; prev_space = 1; }
        } else {
            out[o++] = (char)c; prev_space = 0;
        }
    }
    while (o > 0 && out[o-1] == ' ') o--;
    out[o] = '\0';
    return o;
}

/* Boundary check: is p the START of an attribute name (not the tail of
 * a longer name like data-name)? */
static int attr_name_starts_here(const char *pos, const char *p) {
    if (p <= pos) return 1;
    char prev = p[-1];
    /* Attribute names are preceded by whitespace, a quote-end, or '<'. */
    return isspace((unsigned char)prev) || prev == '<' ||
           prev == '"' || prev == '\'';
}

/* Find attr="value" after pos (attribute name is case-insensitive and
 * must not be the tail of a longer attribute name). */
static int find_attr_value(const char *pos, const char *attr,
                           char *out, size_t outsz) {
    size_t al = strlen(attr);
    for (const char *p = pos; *p; p++) {
        if (strncasecmp(p, attr, al) != 0) continue;
        if (!attr_name_starts_here(pos, p)) continue;
        const char *q = p + al;
        while (*q == ' ' || *q == '\t') q++;
        if (*q != '=') continue;
        q++;
        while (*q == ' ' || *q == '\t') q++;
        char quote = 0;
        if (*q == '"' || *q == '\'') { quote = *q; q++; }
        const char *end = q;
        if (quote) {
            while (*end && *end != quote) end++;
            if (!*end) continue;                 /* unterminated */
        } else {
            while (*end && !isspace((unsigned char)*end) &&
                   *end != '>' && *end != '/') end++;
        }
        if (end == q) continue;                  /* empty value */
        copy_trimmed(q, end, out, outsz);
        return out[0] != '\0';
    }
    return 0;
}

/* Find the '>' terminating a tag, skipping over quoted attribute values
 * so a '>' inside value="a>b" doesn't truncate the tag. */
static const char *find_tag_end(const char *p) {
    const char *q = p;
    while (*q) {
        if (*q == '"' || *q == '\'') {
            char quote = *q++;
            while (*q && *q != quote) q++;
            if (!*q) return NULL;
            q++;
            continue;
        }
        if (*q == '>') return q;
        q++;
    }
    return NULL;
}

/* Look for <input ... name="field" ... value="Y"> (either attr order). */
static int find_hidden_input(const char *html, const char *field,
                             char *out, size_t outsz) {
    const char *p = html;
    while ((p = ci_strstr(p, "<input")) != NULL) {
        const char *tag_end = find_tag_end(p);
        if (!tag_end) break;
        size_t taglen = (size_t)(tag_end - p);
        char *tag = strndup(p, taglen);
        if (!tag) { p = tag_end + 1; continue; }

        int matched = 0;
        char namebuf[buf_medium] = {0};
        if (find_attr_value(tag, "name", namebuf, sizeof(namebuf)) &&
            strcasecmp(namebuf, field) == 0) {
            if (find_attr_value(tag, "value", out, outsz) && out[0])
                matched = 1;
        }
        free(tag);
        if (matched) return 1;
        p = tag_end + 1;
    }
    return 0;
}

/* Look for <meta name="X" content="Y">. */
static int find_meta(const char *html, const char *name,
                     char *out, size_t outsz) {
    const char *p = html;
    while ((p = ci_strstr(p, "<meta")) != NULL) {
        const char *tag_end = find_tag_end(p);
        if (!tag_end) break;
        char *tag = strndup(p, (size_t)(tag_end - p));
        if (!tag) { p = tag_end + 1; continue; }

        int matched = 0;
        char namebuf[buf_medium] = {0};
        if (find_attr_value(tag, "name", namebuf, sizeof(namebuf)) &&
            strcasecmp(namebuf, name) == 0) {
            if (find_attr_value(tag, "content", out, outsz) && out[0])
                matched = 1;
        }
        free(tag);
        if (matched) return 1;
        p = tag_end + 1;
    }
    return 0;
}

/* Scan Set-Cookie lines in hdrfile for Name=Value where Name matches
 * CSRF_COOKIE_NAMES. On success fills out (value) and out_name
 * (the actual cookie name that matched). */
static int find_csrf_cookie(const char *hdrfile, char *out, size_t outsz,
                            char *out_name, size_t namesz) {
    FILE *fp = fopen(hdrfile, "r");
    if (!fp) return 0;
    char line[buf_xxxlarge];
    int found = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strncasecmp(line, "Set-Cookie:", 11) != 0) continue;
        char *p = line + 11;
        while (*p == ' ' || *p == '\t') p++;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        size_t nlen = (size_t)(eq - p);
        char name[buf_medium];
        if (nlen >= sizeof(name)) continue;
        memcpy(name, p, nlen); name[nlen] = '\0';
        /* trim trailing spaces from the name */
        size_t nn = nlen;
        while (nn > 0 && (name[nn-1] == ' ' || name[nn-1] == '\t'))
            name[--nn] = '\0';
        for (int i = 0; CSRF_COOKIE_NAMES[i]; i++) {
            if (strcasecmp(name, CSRF_COOKIE_NAMES[i]) != 0) continue;
            char *val = eq + 1;
            char *end = val;
            while (*end && *end != ';' && *end != '\r' && *end != '\n') end++;
            copy_trimmed(val, end, out, outsz);
            if (out[0]) {
                snprintf(out_name, namesz, "%s", name);
                found = 1;
            }
            break;
        }
        if (found) break;
    }
    fclose(fp);
    return found;
}

/* Read a whole file into a malloc'd NUL-terminated buffer. */
static char *read_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); return NULL; }
    size_t got = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[got] = '\0';
    if (out_len) *out_len = got;
    return buf;
}

/* Build "<pid>-suffixed" temp/report paths with truncation checks. */
static void build_path(char *dst, size_t dstsz, const char *dir,
                       const char *fmt, long pid) {
    int n = snprintf(dst, dstsz, fmt, dir, pid);
    if (n < 0 || (size_t)n >= dstsz) {
        fprintf(stderr, "[-] csrf: output path truncated\n");
        if (dstsz) dst[0] = '\0';
    }
}

/* ============================================================
 * Public API
 * ============================================================ */

/* The report file contains the recovered token (first hit) in a
 * machine-readable line so csrf_validate() can reuse it:
 *   token=<value>
 *   token_source=<cookie|meta|form|js>
 *   token_name=<name>
 *   cookie_jar=<path>       (persisted for validation)
 */
int csrf_scan(const char *url, const char *output_dir) {
    if (!url || !output_dir) return -1;

    printf("[csrf] Scanning %s (GET, cookie jar, token values)\n", url);

    char bodyfile[buf_xxlarge], hdrfile[buf_xxlarge], jarfile[buf_xxlarge];
    char report[buf_xxlarge];
    build_path(bodyfile, sizeof(bodyfile), "%s/csrf_body_%ld.html",
               output_dir, (long)getpid());
    build_path(hdrfile,  sizeof(hdrfile),  "%s/csrf_hdr_%ld.txt",
               output_dir, (long)getpid());
    build_path(jarfile,  sizeof(jarfile),  "%s/csrf_jar_%ld.txt",
               output_dir, (long)getpid());
    /* pid-suffix the report too, so concurrent scans don't clobber it. */
    build_path(report,   sizeof(report),   "%s/csrf_results_%ld.txt",
               output_dir, (long)getpid());
    if (!bodyfile[0] || !hdrfile[0] || !jarfile[0] || !report[0]) return -1;

    curl_result res;
    if (!run_curl(url, NULL, NULL, bodyfile, hdrfile, jarfile, &res)) {
        fprintf(stderr, "[-] csrf: GET failed for %s\n", url);
        unlink(bodyfile); unlink(hdrfile); unlink(jarfile);
        return -1;
    }

    printf("[csrf] HTTP %ld %s\n", res.code, res.url);

    FILE *fp = fopen(report, "w");
    if (!fp) {
        fprintf(stderr, "[-] cannot write %s: %s\n", report, strerror(errno));
        unlink(bodyfile); unlink(hdrfile); unlink(jarfile);
        return -1;
    }
    fprintf(fp, "# CSRF scan of %s\n", url);
    fprintf(fp, "http_code=%ld\n", res.code);
    fprintf(fp, "effective_url=%s\n", res.url);
    fprintf(fp, "report=%s\n", report);

    if (res.code >= 400) {
        printf("[csrf] HTTP %ld — error page, result inconclusive "
               "(auth or path required)\n", res.code);
        fprintf(fp, "result=inconclusive\n");
        fprintf(fp, "reason=HTTP %ld\n", res.code);
        fclose(fp);
        unlink(bodyfile); unlink(hdrfile); unlink(jarfile);
        return -1;
    }

    char *html = read_file(bodyfile, NULL);
    if (!html) {
        fprintf(stderr, "[-] cannot read %s\n", bodyfile);
        fprintf(fp, "result=error\n");
        fclose(fp);
        unlink(bodyfile); unlink(hdrfile); unlink(jarfile);
        return -1;
    }

    char token[buf_xxlarge] = {0};
    char source[buf_xxsmall]  = {0};
    char tname[buf_medium]  = {0};
    int  found = 0;

    /* 1. Cookie (double-submit pattern). Returns the matched name. */
    if (!found) {
        char val[buf_xxlarge], cname[buf_medium];
        if (find_csrf_cookie(hdrfile, val, sizeof(val),
                             cname, sizeof(cname))) {
            snprintf(token,  sizeof(token),  "%s", val);
            snprintf(source, sizeof(source), "cookie");
            snprintf(tname,  sizeof(tname),  "%s", cname);
            found = 1;
        }
    }

    /* 2. Meta tag. */
    if (!found) {
        for (int i = 0; CSRF_META_NAMES[i] && !found; i++) {
            char val[buf_xxlarge];
            if (find_meta(html, CSRF_META_NAMES[i], val, sizeof(val))) {
                snprintf(token, sizeof(token), "%s", val);
                snprintf(source, sizeof(source), "meta");
                snprintf(tname, sizeof(tname), "%s", CSRF_META_NAMES[i]);
                found = 1;
            }
        }
    }

    /* 3. Hidden form input. */
    if (!found) {
        for (int i = 0; CSRF_FORM_FIELDS[i] && !found; i++) {
            char val[buf_xxlarge];
            if (find_hidden_input(html, CSRF_FORM_FIELDS[i],
                                  val, sizeof(val))) {
                snprintf(token, sizeof(token), "%s", val);
                snprintf(source, sizeof(source), "form");
                snprintf(tname, sizeof(tname), "%s", CSRF_FORM_FIELDS[i]);
                found = 1;
            }
        }
    }

    /* 4. Fallback: token-bearing JS variable.
     *    e.g. window.csrfToken = "..."  /  "csrfToken":"..."
     *    Only accept a plausible value (>= 16 chars, non-whitespace).
     *    The closing-quote search skips escaped quotes (\") so JSON
     *    strings containing quotes don't truncate the value. */
    if (!found) {
        static const char *js_names[] = {
            "csrfToken", "csrf_token", "XSRF-TOKEN", "_csrf", NULL
        };
        for (int i = 0; js_names[i] && !found; i++) {
            const char *hit = NULL;
            char needle[buf_small];
            snprintf(needle, sizeof(needle), "\"%s\"", js_names[i]);
            if ((hit = ci_strstr(html, needle)) == NULL) continue;
            const char *c = strchr(hit, ':');
            if (!c) c = strchr(hit, '=');
            if (!c) continue;
            c++;
            while (*c == ' ' || *c == '\t') c++;
            if (*c == '"' || *c == '\'') {
                char q = *c++;
                const char *e = c;
                while (*e && *e != q) {
                    if (*e == '\\' && e[1]) e++;   /* skip escaped char */
                    e++;
                }
                if (*e && e - c >= 16) {
                    copy_trimmed(c, e, token, sizeof(token));
                    snprintf(source, sizeof(source), "js");
                    snprintf(tname, sizeof(tname), "%s", js_names[i]);
                    found = token[0] != '\0';
                }
            }
        }
    }

    if (found) {
        printf("[csrf] Found token via %s (%s): %.16s...\n",
               source, tname, token);
        fprintf(fp, "result=found\n");
        fprintf(fp, "token_source=%s\n", source);
        fprintf(fp, "token_name=%s\n", tname);
        fprintf(fp, "token=%s\n", token);
        /* Persist the jar path so csrf_validate() can reuse the SAME
         * session/cookies (required for double-submit and
         * session-bound tokens). Jar is NOT deleted here. */
        fprintf(fp, "cookie_jar=%s\n", jarfile);
    } else {
        printf("[csrf] No CSRF token value found on %s\n", url);
        fprintf(fp, "result=not_found\n");
        for (int i = 0; CSRF_ERROR_PHRASES[i]; i++) {
            if (find_string_in_file(bodyfile, CSRF_ERROR_PHRASES[i])) {
                fprintf(fp, "server_mentions_csrf=%s\n",
                        CSRF_ERROR_PHRASES[i]);
                break;
            }
        }
    }

    free(html);
    fclose(fp);
    unlink(bodyfile); unlink(hdrfile);
    /* jarfile deliberately kept when a token was found (validate needs it);
     * removed only when nothing was found. */
    if (!found) unlink(jarfile);
    return found ? 1 : 0;
}

/* Parse token=, token_name=, token_source=, cookie_jar= and the report
 * path back out of the report file. */
static int load_token_from_report(const char *report,
                                  char *token, size_t toksz,
                                  char *name,  size_t namesz,
                                  char *source, size_t srcsz,
                                  char *jar,    size_t jarsz) {
    FILE *fp = fopen(report, "r");
    if (!fp) return 0;
    char line[buf_xxlarge];
    int have_tok = 0, have_name = 0, have_src = 0;
    while (fgets(line, sizeof(line), fp)) {
        char *nl = strchr(line, '\n'); if (nl) *nl = '\0';
        if (strncmp(line, "token=", 6) == 0) {
            snprintf(token, toksz, "%s", line + 6); have_tok = 1;
        } else if (strncmp(line, "token_name=", 11) == 0) {
            snprintf(name, namesz, "%s", line + 11); have_name = 1;
        } else if (strncmp(line, "token_source=", 13) == 0) {
            snprintf(source, srcsz, "%s", line + 13); have_src = 1;
        } else if (strncmp(line, "cookie_jar=", 11) == 0) {
            snprintf(jar, jarsz, "%s", line + 11);
        }
    }
    fclose(fp);
    return have_tok && have_name && have_src;
}

/* Build a urlencoded body "name=value&name2=value2". Caller frees. */
static char *make_body(const char *name, const char *value) {
    size_t vlen = strlen(value);
    char *enc = malloc(vlen * 3 + 1);
    if (!enc) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < vlen; i++) {
        unsigned char c = (unsigned char)value[i];
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            enc[o++] = (char)c;
        } else {
            o += sprintf(enc + o, "%%%02X", c);
        }
    }
    enc[o] = '\0';
    /* NOTE: name is one of our fixed field-name constants, so it is not
     * URL-encoded here — safe by construction, not by generality. */
    char *body = NULL;
    if (asprintf(&body, "%s=%s", name, enc) < 0) body = NULL;
    free(enc);
    return body;
}

int csrf_validate(const char *url, const char *output_dir) {
    if (!url || !output_dir) return -1;

    /* Locate the report; supports the pid-suffixed name used by
     * csrf_scan() as well as the legacy fixed name. */
    char report[buf_xxlarge];
    build_path(report, sizeof(report), "%s/csrf_results_%ld.txt",
               output_dir, (long)getpid());
    FILE *probe = fopen(report, "r");
    if (!probe) {
        snprintf(report, sizeof(report), "%s/csrf_results.txt", output_dir);
        probe = fopen(report, "r");
    }
    if (probe) fclose(probe);
    else {
        fprintf(stderr, "[-] csrf: no report in %s; run csrf_scan() first\n",
                output_dir);
        return -1;
    }

    char token[buf_xxxlarge] = {0}, name[buf_xxxlarge] = {0};
    char source[buf_xxxlarge] = {0}, scan_jar[buf_xxxlarge] = {0};
    if (!load_token_from_report(report, token, sizeof(token),
                                name, sizeof(name),
                                source, sizeof(source),
                                scan_jar, sizeof(scan_jar))) {
        fprintf(stderr, "[-] csrf: no token in %s; run csrf_scan() first\n",
                report);
        return -1;
    }

    if (strcasecmp(source, "form") != 0) {
        printf("[csrf] validate: token source is '%s'; "
               "submitting as %s\n", source, name);
    }

    char body_with[buf_xxlarge], body_without[buf_xxlarge];
    char hdr_w[buf_xxlarge], hdr_o[buf_xxlarge];
    char jar_w[buf_xxlarge], jar_o[buf_xxlarge];
    char resp_w[buf_xxlarge], resp_o[buf_xxlarge];
    build_path(body_with,    sizeof(body_with),    "%s/csrf_with_%ld.txt",
               output_dir, (long)getpid());
    build_path(body_without, sizeof(body_without), "%s/csrf_without_%ld.txt",
               output_dir, (long)getpid());
    build_path(hdr_w,  sizeof(hdr_w),  "%s/csrf_hw_%ld.txt",
               output_dir, (long)getpid());
    build_path(hdr_o,  sizeof(hdr_o),  "%s/csrf_ho_%ld.txt",
               output_dir, (long)getpid());
    build_path(jar_w,  sizeof(jar_w),  "%s/csrf_jarw_%ld.txt",
               output_dir, (long)getpid());
    build_path(jar_o,  sizeof(jar_o),  "%s/csrf_jaro_%ld.txt",
               output_dir, (long)getpid());
    build_path(resp_w, sizeof(resp_w), "%s/csrf_rw_%ld.txt",
               output_dir, (long)getpid());
    build_path(resp_o, sizeof(resp_o), "%s/csrf_ro_%ld.txt",
               output_dir, (long)getpid());

    /* Reuse the scan's cookie jar so session-bound / double-submit tokens
     * are validated in the same session they were issued to. Snapshot it
     * once per request so the two POSTs don't mutate each other's state. */
    const char *jar_src = scan_jar[0] ? scan_jar : NULL;
    if (jar_src) {
        char cmd[buf_xxlarge * 2];
        char qs[buf_xxlarge], qw[buf_xxlarge], qo[buf_xxlarge];
        sh_quote(jar_src, qs, sizeof(qs));
        sh_quote(jar_w,   qw, sizeof(qw));
        sh_quote(jar_o,   qo, sizeof(qo));
        int n = snprintf(cmd, sizeof(cmd), "cp %s %s && cp %s %s",
                         qs, qw, qs, qo);
        if (n < 0 || (size_t)n >= sizeof(cmd) || system(cmd) != 0) {
            fprintf(stderr, "[-] csrf: cannot snapshot cookie jar\n");
            jar_src = NULL;
        }
    }
    if (!jar_src) {
        unlink(jar_w); unlink(jar_o);
        jar_w[0] = '\0'; jar_o[0] = '\0';   /* run without cookies */
    }

    int protected_ = 0;   /* initialized BEFORE any goto */
    int rc = -1;

    char *formbody = make_body(name, token);
    if (!formbody) goto cleanup;

    FILE *bf = fopen(body_with, "wb");
    if (!bf) { free(formbody); goto cleanup; }
    fwrite(formbody, 1, strlen(formbody), bf);
    fclose(bf);
    free(formbody);

    FILE *be = fopen(body_without, "wb");   /* empty body */
    if (!be) goto cleanup;
    fclose(be);

    /* For the with-token POST we pass method=NULL (curl infers POST from
     * -d) so redirects follow default semantics instead of -X POST -L
     * re-POSTing on every hop. */
    curl_result r_with, r_without;
    if (!run_curl(url, NULL, body_with, resp_w, hdr_w, jar_w, &r_with)) {
        fprintf(stderr, "[-] csrf: validate POST (with token) failed\n");
        goto cleanup;
    }
    if (!run_curl(url, "POST", body_without, resp_o, hdr_o, jar_o,
                  &r_without)) {
        fprintf(stderr, "[-] csrf: validate POST (without token) failed\n");
        goto cleanup;
    }

    printf("[csrf] validate: with token -> HTTP %ld | without -> HTTP %ld\n",
           r_with.code, r_without.code);

    if (r_without.code >= 400 && r_with.code < 400) {
        protected_ = 1;           /* only the tokenless one was rejected */
    } else if (r_without.code != r_with.code) {
        protected_ = 1;           /* different outcome */
    } else {
        /* Same status: compare bodies for CSRF error phrasing. */
        size_t wl = 0, ol = 0;
        char *bw = read_file(resp_w, &wl);
        char *bo = read_file(resp_o, &ol);
        if (bw && bo) {
            int w_err = 0, o_err = 0;
            for (int i = 0; CSRF_ERROR_PHRASES[i]; i++) {
                if (strstr(bw, CSRF_ERROR_PHRASES[i])) w_err = 1;
                if (strstr(bo, CSRF_ERROR_PHRASES[i])) o_err = 1;
            }
            if (o_err && !w_err) protected_ = 1;
        }
        free(bw); free(bo);
    }

    FILE *fp = fopen(report, "a");
    if (fp) {
        fprintf(fp, "validation=done\n");
        fprintf(fp, "http_with_token=%ld\n",    r_with.code);
        fprintf(fp, "http_without_token=%ld\n", r_without.code);
        fprintf(fp, "protected=%d\n", protected_);
        fclose(fp);
    }

    printf("[csrf] CSRF protection %s on %s\n",
           protected_ ? "CONFIRMED" : "NOT confirmed", url);
    rc = protected_;

cleanup:
    unlink(body_with); unlink(body_without);
    unlink(hdr_w); unlink(hdr_o);
    unlink(jar_w); unlink(jar_o);   /* snapshots only; scan jar is kept */
    unlink(resp_w); unlink(resp_o);
    return rc;
}

/* ============================================================
 * Legacy entry point — kept so glassworm_run() keeps compiling.
 * Returns: 1 found, 0 not found, -1 error/inconclusive.
 * ============================================================ */

int csrf_token_exists(char *target_url, char *output_dir) {
    return csrf_scan(target_url, output_dir);
}