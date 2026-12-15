/* UCX configuration parser through the public API: ucp_config_read() then
 * ucp_config_modify(name, value) for each "NAME=VALUE" line of the input
 * (src/ucs/config/parser.c and every ucs_config_sscanf_* value type), then
 * ucp_config_print() of the result. Nothing is kept across inputs: each input
 * reads a fresh config and releases it. */
#include "fuzz_common.h"
#include <stdio.h>

static FILE *g_null;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    fuzz_env("tcp,self");
    g_null = fopen("/dev/null", "w");
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ucp_config_t *config;
    char         *text = malloc(size + 1);
    char         *line, *save = NULL;

    memcpy(text, data, size);
    text[size] = '\0';
    if (ucp_config_read(NULL, NULL, &config) != UCS_OK) {
        free(text);
        return 0;
    }
    for (line = strtok_r(text, "\n", &save); line != NULL;
         line = strtok_r(NULL, "\n", &save)) {
        char *eq = strchr(line, '=');
        if (eq == NULL) {
            continue;
        }
        *eq = '\0';
        (void)ucp_config_modify(config, line, eq + 1);
    }
    ucp_config_print(config, g_null, "fuzz",
                     UCS_CONFIG_PRINT_CONFIG | UCS_CONFIG_PRINT_HIDDEN);
    ucp_config_release(config);
    free(text);
    return 0;
}
