#include <stdlib.h>
#include <string.h>
void copy(char *input) {
    char *buffer = malloc(32);
    memcpy(buffer, input, 4);
    free(buffer);
}
int read(char *input) {
    char *buffer = malloc(32);
    int value = buffer[1];
    free(buffer);
    return value;
}
