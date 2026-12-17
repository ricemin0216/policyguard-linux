#include <stdlib.h>
#include <string.h>
char *copy_after_free(char *input) {
    char *buffer = malloc(32);
    free(buffer);
    return strcpy(buffer, input);  // EXPECT_FINDING
}
char *write_after_free(char *input) {
    char *buffer = malloc(32);
    free(buffer);
    buffer[0] = input[0];  // EXPECT_FINDING
    return buffer;
}
