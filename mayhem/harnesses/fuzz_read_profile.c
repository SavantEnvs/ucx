/*
 * fuzz_read_profile: the ucx_read_profile tool (src/tools/profile/read_profile.c) on an untrusted
 * profile dump. The tool mmaps the file and trusts the header's env_vars/locations/threads offsets
 * and sizes, and ucs_profile_calc_num_threads() (src/ucs/profile/profile.c) divides by values
 * derived from them.
 *
 * read_profile.c is compiled unchanged with -Dmain=ucx_read_profile_main (mayhem/build.sh). Each
 * input is written to a fresh mkstemp() file under $TMPDIR and passed as the profile file, exactly
 * as the tool takes it on its command line. "-r" (raw output) is always passed: without it the tool
 * may fork a pager (redirect_output()), which is terminal handling, not parsing.
 *
 * State: the tool's only globals are getopt's optind (reset per input) and output_pipefds (used
 * only by the pager path, which -r skips). stdout goes to /dev/null so printing stays cheap; the
 * tool still formats every field.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int ucx_read_profile_main(int argc, char **argv);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    if (freopen("/dev/null", "w", stdout) == NULL) {
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const char *tmpdir = getenv("TMPDIR");
    char path[4096];
    char *argv[4];
    size_t off;
    ssize_t n;
    int fd;

    if ((tmpdir == NULL) || (*tmpdir == '\0')) {
        tmpdir = "/tmp";
    }
    snprintf(path, sizeof(path), "%s/fuzz_read_profile.XXXXXX", tmpdir);
    fd = mkstemp(path);
    if (fd < 0) {
        abort();
    }
    for (off = 0; off < size; off += (size_t)n) {
        n = write(fd, data + off, size - off);
        if (n <= 0) {
            abort();
        }
    }
    close(fd);

    argv[0] = "ucx_read_profile";
    argv[1] = "-r";
    argv[2] = path;
    argv[3] = NULL;
    optind  = 1;
    ucx_read_profile_main(3, argv);
    fflush(stdout);

    unlink(path);
    return 0;
}
