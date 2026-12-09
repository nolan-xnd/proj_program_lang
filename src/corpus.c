#include <signal.h>
#include "dfuzz.h"
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

bool corpus_add(Corpus *corpus, const uint8_t *data, size_t len) {
    if (corpus->count == DF_MAX_CORPUS) return false;
    for (size_t i = 0; i < corpus->count; ++i)
        if (corpus->entries[i].len == len && !memcmp(corpus->entries[i].data, data, len)) return false;
    Input *entry = &corpus->entries[corpus->count++];
    entry->data = xmalloc(len); entry->len = len;
    memcpy(entry->data, data, len);
    return true;
}
void corpus_load(Corpus *corpus, const char *directory) {
    struct dirent **entries;
    int count = scandir(directory, &entries, NULL, alphasort);
    if (count < 0) die(directory);
    for (int i = 0; i < count; ++i) {
        if (entries[i]->d_name[0] != '.') {
            char path[4096]; struct stat st;
            path_join(path, sizeof path, directory, entries[i]->d_name);
            if (lstat(path, &st)) die(path);
            if (S_ISREG(st.st_mode)) {
                if (corpus->count == DF_MAX_CORPUS) { fprintf(stderr, "too many seeds\n"); exit(2); }
                Input input = read_input(path);
                corpus_add(corpus, input.data, input.len);
                free(input.data);
            }
        }
        free(entries[i]);
    }
    free(entries);
    if (!corpus->count) { fprintf(stderr, "seed directory has no regular files\n"); exit(2); }
}
void corpus_free(Corpus *corpus) {
    for (size_t i = 0; i < corpus->count; ++i) free(corpus->entries[i].data);
    corpus->count = 0;
}
