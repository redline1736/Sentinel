#ifndef GLOBAL_H
#define GLOBAL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>
#include <unistd.h>

#define G_DOMAIN_MAX
#define G_DIR_MAX    1536
#define G_PROXY_MAX  (G_DIR_MAX)

#define buf_xxsmall 32
#define buf_xsmall  64
#define buf_small 128
#define buf_medium 256
#define buf_large 512
#define buf_xlarge 1024
#define buf_xxlarge 2048
#define buf_xxxlarge 4096

struct global {
    char domain[buf_large];
    char dir[G_DIR_MAX];
    bool full;
    bool fast;         /* true: --fast-scan mode (skip some steps in the pipeline) */
    bool xss;
    bool deepblue;
    bool urlscan;      /* true: --scan-url mode (skip subdomain, live.txt pre-seeded) */
    bool sitescan;
    bool proxy;        /* true when any proxy path is active */
    bool tor;          /* true specifically for the Tor pool */
    int  proxy_mode;   /* PROXY_NONE / PROXY_TOR / PROXY_CUSTOM / PROXY_ELITE */
    char proxy_list[G_PROXY_MAX]; /* path to user proxy file (PROXY_CUSTOM) */
    char target[G_DOMAIN_MAX];     /* target host for --scan-url / --scan-site */
};



extern struct global g;

#endif