#include <stdio.h>

// 保留独立函数，方便核对函数边界、分支和调用关系。
__attribute__((noinline)) int score(int n) {
    if (n < 0) {
        puts("negative input");
        return -1;
    }
    if (n == 0) return 0;
    return n * 3 + 1;
}

int main(int argc, char **argv) {
    printf("score = %d\n", score(argc - 1));
    return 0;
}
