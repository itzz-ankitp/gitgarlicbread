# Plain Ubuntu 24.04 + the three Ghost Paper lab packages, installed with apt exactly as a lab technician would.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
COPY dist/*.deb /tmp/debs/
RUN apt-get update \
 && apt-get install -y --no-install-recommends /tmp/debs/ghostpaper-lab-common_*.deb /tmp/debs/ghostpaper-lab-master_*.deb /tmp/debs/ghostpaper-lab-node_*.deb iproute2 \
 && rm -rf /var/lib/apt/lists/*
RUN python3 --version && python3 -c "import cryptography; print('cryptography', cryptography.__version__)" && gp-lab-node --version && gp-lab-master --version && id gp-candidate
