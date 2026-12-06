#ifndef GQ_H
#define GQ_H



/* Run every ghostquery stage against one URL:
 * xss -> nuclei -> sql -> openredirect. Results in `path`. */
int ghostquery_full(char *url, char *path, char *hostdir);


#endif /* GQ_H */