#include "../util/util.h"
#include "../global.h"
#include "LFI/lfi.h"

int run_LFI_RFI(const char *url, char *path) {
    if (!url || !path) {
        fprintf(stderr, "[file] invalid arguments\n");
        return 1;
    }

    int ret = run_localfileinclusion(url, path);
    if (ret != 0) {
        fprintf(stderr, "[file] local file inclusion failed\n");
        return ret;
    }

    return 0;
}