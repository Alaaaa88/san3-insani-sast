#include <iostream>
#include <cstring>

void test() {
    char buffer[10];
    strcpy(buffer, "vulnerable text"); // الثغرة المقصودة
}

int main() {
    std::cout << "[*] Running test case...\n";
    test();
    return 0;
}