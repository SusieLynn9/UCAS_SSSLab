FROM ubuntu:18.04

# Install dependencies
RUN dpkg --add-architecture i386 && \
    apt-get update && \
    apt-get install -y \
        python3 \
        python3-pip \
        gcc \
        gdb \
        vim \
        wget \
        curl \
        git \
        file \
        binutils \
        libc6-i386 \
        lib32z1 \
        lib32stdc++6 \
        gcc-multilib \
        checksec \
        patchelf \
    && apt-get clean

# Install pwntools and ROPgadget
RUN pip3 install pwntools ROPgadget

# Install pwndbg
RUN git clone https://github.com/pwndbg/pwndbg /opt/pwndbg && \
    cd /opt/pwndbg && \
    ./setup.sh

# Working directory
WORKDIR /pwn

CMD ["/bin/bash"]
