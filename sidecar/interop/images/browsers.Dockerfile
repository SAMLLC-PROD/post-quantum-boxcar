# S2 interop browser image: Microsoft's Playwright image (Chromium and Firefox
# builds, headless) plus NSS certutil, so each run can make a throwaway profile
# whose NSS database trusts the fixture CA. Building needs the network (apt);
# running never does.
#   docker build -t sidecar-test:s2-browsers - < sidecar/interop/images/browsers.Dockerfile
# Why not Google Chrome / Mozilla Firefox stable images: see results/s2/README.md
# (host disk). The packet asks for the stable releases; they are owed.
ARG BASE=mcr.microsoft.com/playwright:v1.65.0-noble
FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends libnss3-tools \
    && rm -rf /var/lib/apt/lists/* && certutil -H >/dev/null 2>&1; command -v certutil
