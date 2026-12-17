#include <stdlib.h>
#include <string.h>
void release_owned_object(void) {
    char *buffer = malloc(32);
    if (buffer == NULL) return;
    strcpy(buffer, "fixed");
    free(buffer);
}
