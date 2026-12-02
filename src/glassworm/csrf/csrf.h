#ifndef CSRF_H
#define CSRF_H

/* Legacy API: returns 1 found, 0 not found, -1 error/inconclusive. */
int csrf_token_exists(char *target_url, char *output_dir);

/* Full API: fetch the page (GET, cookies), extract token candidates,
 * write a report, return 1 if a token value was found, 0 if not,
 * -1 on transport/setup error or inconclusive 4xx/5xx. */
int csrf_scan(const char *url, const char *output_dir);

/* Optional validation: POST the form with and without the token and
 * compare responses. Requires a prior csrf_scan() report to reuse the
 * extracted token. Returns 1 if protection confirmed, 0 if not, -1 error. */
int csrf_validate(const char *url, const char *output_dir);

#endif /* CSRF_H */