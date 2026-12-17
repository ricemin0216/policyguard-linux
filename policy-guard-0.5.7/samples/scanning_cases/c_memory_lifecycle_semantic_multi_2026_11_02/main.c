#include <stdlib.h>
#include <string.h>
void copy(char *input) {
    char *buffer = malloc(32);
    free(buffer);
    memcpy(buffer, input, 4);  // EXPECT_FINDING
}
int read(char *input) {
    char *buffer = malloc(32);
    free(buffer);
    return buffer[1];  // EXPECT_FINDING
}
