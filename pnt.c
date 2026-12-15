// Direct Linux syscall to read input (e.g., from stdin) without standard libraries
long sys_read(int fd, void *buf, unsigned long count) {
    long ret;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "a" (0), "D" (fd), "S" (buf), "d" (count)
        : "rcx", "r11", "memory"
    );
    return ret;
}

// Direct Linux syscall to write output (e.g., to stdout) without standard libraries
long sys_write(int fd, const void *buf, unsigned long count) {
    long ret;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "a" (1), "D" (fd), "S" (buf), "d" (count)
        : "rcx", "r11", "memory"
    );
    return ret;
}

// Arithmetic functions sharing the exact same signature
int add(int a, int b) { return a + b; }
int sub(int a, int b) { return a - b; }
int mul(int a, int b) { return a * b; }
int dvd(int a, int b) { return (b != 0) ? (a / b) : 0; } // Prevent division by zero

// Convert user input string into an integer (custom atoi replacement)
int str_to_int(char *s) {
    int res = 0, sign = 1, i = 0;
    // Skip leading whitespace and newlines
    while (s[i] == ' ' || s[i] == '\n' || s[i] == '\t') i++;
    // Handle optional negative sign
    if (s[i] == '-') { sign = -1; i++; }
    // Parse digits and accumulate the integer value
    while (s[i] >= '0' && s[i] <= '9') {
        res = res * 10 + (s[i] - '0');
        i++;
    }
    return res * sign;
}

// Print an integer to stdout by converting digits to ASCII characters
void print_int(int n) {
    char buf[16];
    int i = 0, neg = 0;
    if (n == 0) {
        sys_write(1, "0", 1);
        return;
    }
    if (n < 0) {
        neg = 1;
        n = -n;
    }
    // Extract digits in reverse order into the buffer
    while (n > 0) {
        buf[i++] = (n % 10) + '0';
        n /= 10;
    }
    if (neg) buf[i++] = '-';
    // Print characters in the correct order from end to start
    while (i > 0) {
        sys_write(1, &buf[--i], 1);
    }
}

int main() {
    // Array holding the addresses of the 4 functions in order
    int (*ops[4])(int, int) = {add, sub, mul, dvd};
    // Function pointer that moves between functions based on user selection
    int (*ptr)(int, int);
    char buf[32];
    int ch, a, b, res;

    // Infinite loop to keep the program running after each operation
    while (1) {
        // Display menu and read user choice
        sys_write(1, "\n1:Add 2:Sub 3:Mul 4:Div 0:Exit -> ", 35);
        sys_read(0, buf, 31);
        ch = str_to_int(buf);

        // Exit the program if the user enters 0
        if (ch == 0) break;
        // Re-prompt if the input is outside the valid range (1 to 4)
        if (ch < 1 || ch > 4) continue;

        // Point the function pointer to the selected function from the array
        ptr = ops[ch - 1];

        // Read and parse the first integer
        sys_write(1, "Num 1: ", 7);
        sys_read(0, buf, 31);
        a = str_to_int(buf);

        // Read and parse the second integer
        sys_write(1, "Num 2: ", 7);
        sys_read(0, buf, 31);
        b = str_to_int(buf);

        // Execute the function currently pointed to by ptr
        res = ptr(a, b);

        // Print the final result
        sys_write(1, "Result: ", 8);
        print_int(res);
        sys_write(1, "\n", 1);
    }
    return 0;
}
