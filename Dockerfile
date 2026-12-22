# Multi-platform Dockerfile for subScraper reconnaissance tool
# Built and tested on linux/amd64 and linux/arm64; linux/arm/v7 is untested

FROM python:3.11-slim AS base

# Set environment variables
ENV PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

# Install system dependencies
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    git \
    build-essential \
    libssl-dev \
    ca-certificates \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Install Go (required for many recon tools). The architecture comes from the image itself, so this works with and
# without buildx. Take new versions and checksums from https://go.dev/dl/
ARG GO_VERSION=1.27.5
RUN case "$(dpkg --print-architecture)" in \
        amd64) GO_ARCH=amd64; GO_SHA=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;; \
        arm64) GO_ARCH=arm64; GO_SHA=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;; \
        armhf) GO_ARCH=armv6l; GO_SHA=405cb7f96e3be002c3751cff0ee4ac18a64358e3bb7c4a33321e91efbaca8b66 ;; \
        *) echo "Unsupported architecture: $(dpkg --print-architecture)" && exit 1 ;; \
    esac && \
    wget -q "https://go.dev/dl/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz" -O /tmp/go.tar.gz && \
    echo "${GO_SHA}  /tmp/go.tar.gz" | sha256sum -c - && \
    tar -C /usr/local -xzf /tmp/go.tar.gz && \
    rm /tmp/go.tar.gz

ENV PATH="/usr/local/go/bin:${PATH}" \
    GOPATH="/root/go" \
    GOBIN="/root/go/bin"

ENV PATH="${GOBIN}:${PATH}"

# Install reconnaissance tools using Go
RUN go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest && \
    go install -v github.com/tomnomnom/assetfinder@latest && \
    go install -v github.com/tomnomnom/waybackurls@latest && \
    go install -v github.com/lc/gau/v2/cmd/gau@latest && \
    go install -v github.com/gwen001/github-subdomains@latest && \
    go install -v github.com/owasp-amass/amass/v4/...@latest

# Install ffuf
RUN go install -v github.com/ffuf/ffuf/v2@latest

# Install gowitness for screenshots
RUN go install -v github.com/sensepost/gowitness@latest

# Install findomain (binary release). Pinned, so a renamed file fails the build instead of silently skipping the tool.
ARG FINDOMAIN_VERSION=11.0.0
RUN case "$(dpkg --print-architecture)" in \
        amd64) ASSET=findomain-linux.zip ;; \
        arm64) ASSET=findomain-aarch64.zip ;; \
        armhf) ASSET=findomain-armv7.zip ;; \
        *) exit 1 ;; \
    esac && \
    wget -q "https://github.com/Findomain/Findomain/releases/download/${FINDOMAIN_VERSION}/${ASSET}" -O /tmp/findomain.zip && \
    unzip -q /tmp/findomain.zip -d /usr/local/bin && \
    chmod +x /usr/local/bin/findomain && \
    rm /tmp/findomain.zip && \
    findomain --version

# gowitness needs a browser for screenshots
RUN apt-get update && apt-get install -y --no-install-recommends chromium fonts-liberation fonts-noto-color-emoji \
    && rm -rf /var/lib/apt/lists/*
ENV CHROME_PATH=/usr/bin/chromium

# Install Python-based tools
RUN pip install --no-cache-dir sublist3r

# Install nikto (Perl) from its release tag: Debian only ships an old version, in non-free
ARG NIKTO_VERSION=2.6.1
RUN apt-get update && apt-get install -y --no-install-recommends \
        perl libnet-ssleay-perl libjson-perl libxml-writer-perl \
    && rm -rf /var/lib/apt/lists/* && \
    git clone -q --depth 1 --branch "${NIKTO_VERSION}" https://github.com/sullo/nikto /opt/nikto && \
    chmod +x /opt/nikto/program/nikto.pl && \
    ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto && \
    nikto -Version

# Install nmap
RUN apt-get update && apt-get install -y nmap && rm -rf /var/lib/apt/lists/*

# Create working directory
WORKDIR /app

# Python dependencies (psutil for resource monitoring; see requirements.txt)
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r /app/requirements.txt

# Copy application files
COPY main.py /app/
COPY README.md /app/
# Nuclei templates bundled with this repo - run alongside the official set
COPY nuclei-templates/ /app/nuclei-templates/

# Create data directory
# This directory stores all application data including:
# - state.json: scan results and subdomain data
# - config.json: application configuration
# - completed_jobs.json: job history (NEW - keeps reports visible in dashboard)
# - monitors.json: monitor configurations
# - history/: domain-specific command logs
# - screenshots/: captured screenshots
# - backups/: automatic and manual backups
RUN mkdir -p /app/recon_data

# Declare volume for persistent data
# Mount this directory to preserve data across container restarts:
#   docker run -v $(pwd)/recon_data:/app/recon_data ...
VOLUME ["/app/recon_data"]

# Expose port for web interface
EXPOSE 8342

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8342/login || exit 1

# Default command - launch web server
CMD ["python3", "main.py", "--host", "0.0.0.0", "--port", "8342"]
