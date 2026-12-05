#include "../util/util.h"
#include "../global.h"
#include "../http/http.h"
#include "reconix.h"
#include <pthread.h>
#include <string.h>

static char wordlist_path[] = "/usr/share/seclists/Discovery/Web-Content/common.txt";

#define NUM_THREADS 4
#define MAX_LINES   8192   /* cap, or grow dynamically */

struct thread_data {
    char target_url[buf_xlarge];
    char (*words)[buf_medium];  /* pointer to this thread's slice */
    int   count;
    FILE *fp;
    pthread_mutex_t *fp_mutex;  /* shared output lock */
};

static void *enumerate(void *arg) {
    struct thread_data *td = (struct thread_data *)arg;
    request r = {0};
    for (int i = 0; i < td->count; i++) {
        request r = {0};
        char url[buf_xxlarge];
        snprintf(url, sizeof(url), "%s/%s", td->target_url, td->words[i]);
        int status = http_send_get(&r, url);
        if (status == 200) {
            pthread_mutex_lock(td->fp_mutex);
            fprintf(td->fp, "%s\n", url);
            printf("[+] Found: %s\n", url);
            pthread_mutex_unlock(td->fp_mutex);
        }
        sleep_ms(100);  /* avoid overwhelming the target */
        request_free(&r);
    }
    
    return NULL;
}

int reconix_run(char *target_url, char *hostdir) {
    FILE *fp = fopen(wordlist_path, "r");
    if (!fp) {
        fprintf(stderr, "[-] Failed to open wordlist: %s\n", wordlist_path);
        return 1;
    }

    char path[buf_xlarge];
    snprintf(path, sizeof(path), "%s/reconix.txt", hostdir);

    /* Load whole wordlist first */
    static char words[MAX_LINES][buf_medium];
    int total = 0;
    char line[buf_medium];
    while (total < MAX_LINES && fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '\0') continue;
        snprintf(words[total], buf_medium, "%s", line);
        total++;
    }
    fclose(fp);

    FILE *out = fopen(path, "w");
    if (!out) {
        fprintf(stderr, "[-] Failed to open output: %s\n", path);
        return 1;
    }

    pthread_mutex_t fp_mutex = PTHREAD_MUTEX_INITIALIZER;
    pthread_t threads[NUM_THREADS];
    struct thread_data data[NUM_THREADS];

    int chunk = (total + NUM_THREADS - 1) / NUM_THREADS;

    for (int i = 0; i < NUM_THREADS; i++) {
        snprintf(data[i].target_url, sizeof(data[i].target_url), "%s", target_url);

        data[i].fp       = out;
        data[i].fp_mutex = &fp_mutex;

        int start = i * chunk;
        int count = total - start;
        if (count > chunk)
            count = chunk;
        if (count < 0)
            count = 0;

        data[i].words = words + start;
        data[i].count = count;

        pthread_create(&threads[i], NULL, enumerate, &data[i]);
    }

    for (int i = 0; i < NUM_THREADS; i++)
        pthread_join(threads[i], NULL);

    pthread_mutex_destroy(&fp_mutex);
    fclose(out);
    return 0;
}