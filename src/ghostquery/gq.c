#define _DEFAULT_SOURCE
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <ctype.h>
#include <curl/curl.h>
#include <fcntl.h>
#include <dirent.h>
#include <signal.h>

#include "../util/util.h"
#include "../prox/prox.h"
#include "../chrome/chrome.h"
#include "../http/http.h"
#include "../global.h"
#include "sql/sql.h"
#include "xss/xss.h"
#include "openredirect/oprt.h"
#include "gq.h"

/* ============================================================================
 * ghostquery_full — the full ghostquery chain for one URL
 * ============================================================================ */

int ghostquery_full(char *url, char *path, char *hostdir) {
    if (!url || !path) {
        fprintf(stderr, "ghostquery_full: invalid arguments\n");
        return 1;
    }
    
    printf("[ghostquery_full] Starting on %s\n", url);

    xss_run(url, path, hostdir);
    nuclei_run(url, path);
    sql_run(url, path);
    openredirect_run(url, path);

    printf("[ghostquery_full] Done on %s\n", url);
    return 0;
}
