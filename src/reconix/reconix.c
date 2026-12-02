#include "../util/util.h"
#include "../global.h"

#include "../http/http.h"
#include "reconix.h"

char **thread1;
char **thread2;
char **thread3;
char **thread4;

char wordlist[] = "/usr/share/seclists/Discovery/Web-Content/common.txt";

static void* enumerate(void* arg) {

}

int reconix_run(char *target_url) {
    FILE *fp = fopen(wordlist, "r");

    if (!fp) {
        fclose(fp);
        return 1;
    }

    char root[1024];


    while (fgets(line, sizeof(line), fp)) {
    return 0;
}