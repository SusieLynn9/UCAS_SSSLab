#!/bin/bash
# Environment test script - run inside Docker container

echo "=== Testing 32-bit i386 Support ==="
file /bin/ls
uname -m

echo -e "\n=== Testing Python & pwntools ==="
python3 --version
python3 -c "from pwn import *; print('pwntools:', pwn.version.version)"

echo -e "\n=== Testing ROPgadget ==="
ROPgadget --version || echo "ROPgadget not installed"

echo -e "\n=== Testing GDB ==="
gdb --version | head -1

echo -e "\n=== Testing pwndbg ==="
gdb -batch -ex "pi import pwndbg; print('pwndbg loaded')" 2>&1 | grep -i pwndbg || echo "pwndbg not loaded"

echo -e "\n=== Testing gcc-multilib (32-bit compilation) ==="
echo 'int main(){return 0;}' > /tmp/test.c
gcc -m32 /tmp/test.c -o /tmp/test32 && file /tmp/test32 || echo "32-bit compilation failed"
rm -f /tmp/test.c /tmp/test32

echo -e "\n=== Checking binaries ==="
ls -lh /pwn/binaries/ | tail -6
file /pwn/binaries/ret2text | head -1

echo -e "\n=== Environment Ready ==="
