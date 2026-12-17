#include <stdlib.h>
#include <string.h>
char *copy_before_free(char *input) {
    char *buffer = malloc(32);
    char *copy = strcpy(buffer, input);
    char *result = strdup(copy);
    free(buffer);
    return result;
}
char *write_before_free(char *input) {
    char *buffer = malloc(32);
    buffer[0] = input[0];
    char *result = strdup(buffer);
    free(buffer);
    return result;
}
