#ifndef XSS_H
#define XSS_H


int xss_run(char *url, char *path, char *hostdir);
int nuclei_run(char *url, char *path);
int find_param_reflecting(char *url, char *path);
int file_exists(char *filename);

#endif /* XSS_H */