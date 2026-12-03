FROM --platform=linux/amd64 ubuntu:20.04

ENV DEBIAN_FRONTEND=noninteractive

# Install only essential tools (skip heavy deps like gcc-multilib)
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        python3 \
        python3-pip \
        gdb \
        file \
        libc6-i386 \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Install pwntools (will pull capstone, unicorn, etc.)
RUN pip3 install --no-cache-dir pwntools

# Working directory
WORKDIR /pwn

CMD ["/bin/bash"]
