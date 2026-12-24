// Intentionally unsafe examples — scan input only, never called or run.
// Each function shows one dangerous pattern San3 Insani should flag.
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace vulnerable_examples {

void CopyName(const char* input) {
    char buffer[16];
    strcpy(buffer, input);  // no bound check
}

void AppendSuffix(const char* suffix) {
    char buffer[16] = "report";
    strcat(buffer, suffix);  // no remaining-capacity check
}

void FormatLine(const char* name) {
    char buffer[32];
    sprintf(buffer, "user: %s", name);  // no size limit
}

void ReadLine() {
    char buffer[16];
    gets(buffer);  // cannot be used safely
}

void CopyBlock(const char* input, std::size_t length) {
    char buffer[16];
    memcpy(buffer, input, length);  // length not visibly bounded
}

void RunReport(const char* name) {
    char command[64];
    std::snprintf(command, sizeof(command), "generate-report %s", name);
    system(command);  // shell command built from input
}

void PipeReport(const char* name) {
    char command[64];
    std::snprintf(command, sizeof(command), "generate-report %s", name);
    std::FILE* pipe = popen(command, "r");  // shell command built from input
    if (pipe) std::fclose(pipe);
}

void ReadToken() {
    char buffer[16];
    scanf("%s", buffer);  // no field width
}

void StackBuffer(std::size_t length) {
    char* buffer = static_cast<char*>(alloca(length));  // unbounded stack allocation
    buffer[0] = '\0';
}

int SessionToken() {
    srand(42);  // predictable seed
    return rand();  // predictable value used as a token
}

char* TempName() {
    static char name[64];
    return mktemp(name);  // name only; race before open
}

char* OtherTempName(char* name) {
    return tmpnam(name);  // name only; race before open
}

void PrintUserText(const char* input) {
    printf(input);  // input is the format string
}

}  // namespace vulnerable_examples
