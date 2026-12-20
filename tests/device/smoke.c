/* No SDK headers needed until link time. The device must execute the
 * transformed code before the host accepts its success marker. */
extern int puts(const char *);

__attribute__((noinline)) int sequence(int n) {
    int a = 0, b = 1;
    for (int i = 0; i < n; ++i) {
        int next = a + b;
        a = b;
        b = next;
    }
    return a;
}

int main(void) {
    if (sequence(0) != 0 || sequence(1) != 1 || sequence(12) != 144)
        return 1;
    puts("KAGURA_DEVICE_SMOKE_OK");
    return 0;
}
