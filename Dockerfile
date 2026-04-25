FROM arm64v8/ubuntu:22.04

# Avoid timezone prompts during install
ENV DEBIAN_FRONTEND=noninteractive

# Update and install python + cryptography
RUN apt-update || apt update && \
    apt install -y python3 python3-pip && \
    pip3 install cryptography

# Set working directory
WORKDIR /app
