#!/usr/bin/env bash
# One-time setup of Ethos's sandboxes on macOS (Apple Silicon M3+ / macOS 15+):
#   - Colima Linux VM with nested virtualization (needed for Firecracker/KVM)
#   - gVisor (runsc) registered as a Docker runtime
#   - Firecracker + official guest kernel + a read-only rootfs from the pinned
#     Python image, and the per-command runner ethos-fc-run
#   - ~/.ethos/exec.json pointing Ethos at both engines (mode "auto")
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
GVISOR=20261123.2
FC=v1.18.0
KERNEL=https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/aarch64/vmlinux-6.1.155
IMAGE=python@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89

command -v colima >/dev/null || brew install colima
colima status >/dev/null 2>&1 || colima start --vm-type vz --nested-virtualization --cpu 2 --memory 3 --disk 20 --runtime docker
docker pull -q "$IMAGE" >/dev/null

colima ssh -- bash -s "$GVISOR" "$FC" "$KERNEL" "$IMAGE" <<'VM'
set -euo pipefail
GVISOR=$1 FC=$2 KERNEL=$3 IMAGE=$4
test -e /dev/kvm || { echo "no /dev/kvm: recreate the VM with --nested-virtualization (needs M3+ and macOS 15+)"; exit 1; }
sudo apt-get -qq update >/dev/null && sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y bzip2 e2fsprogs >/dev/null
cd /tmp
# gVisor
U=https://storage.googleapis.com/gvisor/releases/release/$GVISOR/aarch64
curl -fsSLO $U/gvisor.tar.bz2 && curl -fsSLO $U/gvisor.tar.bz2.sha512 && sha512sum -c gvisor.tar.bz2.sha512
mkdir -p g && tar -xjf gvisor.tar.bz2 -C g
sudo install -m 755 g/runsc /usr/local/bin/runsc && sudo install -m 755 g/containerd-shim-runsc-v1 /usr/local/bin/
sudo runsc install && sudo systemctl restart docker
# Firecracker
R=https://github.com/firecracker-microvm/firecracker/releases/download/$FC
curl -fsSLO $R/firecracker-$FC-aarch64.tgz && curl -fsSLO $R/firecracker-$FC-aarch64.tgz.sha256.txt
sha256sum -c firecracker-$FC-aarch64.tgz.sha256.txt && tar -xzf firecracker-$FC-aarch64.tgz
sudo install -m 755 release-$FC-aarch64/firecracker-$FC-aarch64 /usr/local/bin/firecracker
sudo mkdir -p /opt/ethos-fc && sudo chown "$USER" /opt/ethos-fc && cd /opt/ethos-fc
[ -f vmlinux ] || curl -fsSL -o vmlinux "$KERNEL"
rm -rf rootdir && mkdir rootdir
CID=$(docker create "$IMAGE"); docker export "$CID" | sudo tar -x -C rootdir; docker rm "$CID" >/dev/null
sudo tee rootdir/sbin/ethos-init >/dev/null <<'INIT'
#!/bin/sh
# Ethos microVM init: run one command against the workspace drive, save output, power off.
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs -o size=64m tmpfs /tmp
mkdir -p /workspace && mount -t ext4 /dev/vdb /workspace
cd /workspace
export HOME=/tmp TMPDIR=/tmp PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
sh /workspace/.ethos/cmd.sh > /workspace/.ethos/out 2> /workspace/.ethos/err
echo $? > /workspace/.ethos/rc
cd /; sync; umount /workspace
poweroff -f
INIT
sudo chmod 755 rootdir/sbin/ethos-init && sudo mkdir -p rootdir/workspace
sudo rm -f rootfs.ext4 && sudo mkfs.ext4 -q -d rootdir -L ethosroot rootfs.ext4 400M && sudo chown "$USER" rootfs.ext4 && sudo rm -rf rootdir
VM
colima ssh -- sudo tee /usr/local/bin/ethos-fc-run >/dev/null < "$HERE/ethos-fc-run"
colima ssh -- sudo chmod 755 /usr/local/bin/ethos-fc-run

mkdir -p ~/.ethos
cat > ~/.ethos/exec.json <<JSON
{
  "backend": "docker",
  "image": "$IMAGE",
  "oci_runtime": "runsc",
  "timeout_seconds": 30,
  "memory_mb": 512,
  "cpus": 1.0,
  "pids": 64,
  "output_bytes": 65536,
  "stage_dir": "$HOME/.ethos/exec-stage",
  "microvm": {
    "command": ["$(command -v colima)", "ssh", "--", "/usr/local/bin/ethos-fc-run"],
    "memory_mb": 256,
    "vcpus": 1,
    "boot_seconds": 15
  },
  "mode": "auto",
  "budget_mb": 2048
}
JSON
echo "Ethos sandboxes ready: gVisor + Firecracker microVMs (mode auto). Config: ~/.ethos/exec.json"
