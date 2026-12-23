// Exercise the same checks as PID 1 in a temporary sysfs fixture.
#define UNIT_TEST
#include "/board/init.c"

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    puts(probe(argv[1]));
    return 0;
}
