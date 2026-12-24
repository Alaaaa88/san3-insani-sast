// Safe counterparts — San3 Insani must report zero findings here.
// Mentions in comments and strings must not flag: strcpy( system( gets(
// The <filesystem> include must not flag "system" either.
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <random>
#include <string>
#include <vector>

namespace safe_examples {

std::string CopyName(const char* input) {
    return std::string(input);  // sized automatically
}

std::string AppendSuffix(const std::string& suffix) {
    return "report" + suffix;
}

void FormatLine(const char* name, char* buffer, std::size_t size) {
    std::snprintf(buffer, size, "user: %s", name);  // bounded
}

bool ReadLine(char* buffer, std::size_t size) {
    return std::fgets(buffer, static_cast<int>(size), stdin) != nullptr;
}

const char* Describe() {
    return "never call system( with user input";  // string literal, not a call
}

bool ReportExists(const std::filesystem::path& path) {
    return std::filesystem::exists(path);
}

std::vector<char> HeapBuffer(std::size_t length) {
    return std::vector<char>(length);  // heap, sized and owned
}

unsigned int SecureValue() {
    std::random_device device;  // OS-backed randomness
    return device();
}

void PrintUserText(const char* input) {
    std::printf("%s\n", input);  // literal format, input is data
}

std::filesystem::path TempDir() {
    return std::filesystem::temp_directory_path();  // no invented filename race
}

}  // namespace safe_examples
