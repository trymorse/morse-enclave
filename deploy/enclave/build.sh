#!/bin/bash
# Usage: build.sh rootfs|eif|programs <source tar> <version> <environment> <out dir>
# SERVER_LANG=go|rust selects the server language; when unset, a source tar holding server-rs/Cargo.toml without
# go.mod builds Rust and any other source tar builds Go.
# programs compiles a Rust source's two enclave programs barely optimized and builds no image, for the check on a pull request.
# eif builds an arm64 image. nitro-cli takes its kernel from its own architecture, so on an x86_64 Docker server it
# takes the arm64 kernel from nitro-cli's aarch64 package and runs linuxkit for arm64. It also copies out the
# nitro-cli and allocator it built with, which the arm64 hosts run, since Ubuntu packages neither. On x86_64 those
# two are x86_64 binaries, so that out dir holds the right image but is not a bundle a host can run.
# A nitro-cli bump moves both amazonlinux digests, nitro_cli, and the aarch64 RPM's name and SHA-256 together.
set -euo pipefail
step=$1 src=$2 version=$3 environment=$4
out=$(mkdir -p "$5" && cd "$5" && pwd)
src=$(cd "$(dirname "$src")" && pwd)/$(basename "$src")
golang=public.ecr.aws/docker/library/golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
rust=public.ecr.aws/docker/library/rust:1.97.1-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97
amazonlinux=public.ecr.aws/amazonlinux/amazonlinux:2023@sha256:b14d3c9680e4f240c8aa2117f4d4c815a996a7d5b8d266b1113393d2acf92e7b
amazonlinux_amd64=public.ecr.aws/amazonlinux/amazonlinux:2023@sha256:c0b8ebe9081ee3bd6aa827748a61303b5a31595e0f4ff4b2db3b48f1f549d453
# why: ring compiles C for the enclave's target, which nothing in the Rust image does. Zig is a clang that comes as one file
# for either architecture, and one version of it writes the same code on both. PyPI serves its official builds.
zig=0.17.1
zig_amd64="manylinux_2_12_x86_64.manylinux2010_x86_64.musllinux_1_1_x86_64.whl ea6cc5d87b033cf0aedfbc8f9549a908cae6c50ac31f1698188fa48a74524b54"
zig_arm64="manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64.whl b7c5f02fccd40f89b999ee16a1f5ddced56e6182370f8affe494bcf8a28cf07e"
nitro_cli=1.5.0
devel_aarch64=aws-nitro-enclaves-cli-devel-1.5.0-0.amzn2023.aarch64.rpm
devel_aarch64_sha256=028013b5832dfef516ae25786a99465401ec7ad5e0a316f7bad0a792d6512284
arch=$(docker version --format '{{.Server.Arch}}')
zig_wheel=$zig_arm64
[ "$arch" != amd64 ] || { amazonlinux=$amazonlinux_amd64 zig_wheel=$zig_amd64; }
# Resolves a base image to a reference that is present locally, pulling it at most once per host: the mirror, then the
# public registry with retries, then Docker Hub's identical copy (same digest). A rate limit on one registry must not fail
# the build, and the rootfs and eif builds run at the same time, so a local copy is used without asking any registry again.
pull_once() {
  local ref=$1 try
  docker image inspect "$ref" >/dev/null 2>&1 || {
    for try in 1 2 3; do docker pull -q "$ref" >/dev/null 2>&1 && return 0; sleep $((try * 5)); done
    return 1
  }
}
mirrored() {
  local name=${1##*/}
  local copy=${IMAGE_MIRROR:-}/${name%%[:@]*}@${1#*@}
  # Docker Hub serves only the docker/library images under ECR Public's digests; amazonlinux has no such twin.
  local hub=; [[ $1 != public.ecr.aws/docker/library/* ]] || hub=docker.io/library/${name}
  if [ -n "${IMAGE_MIRROR:-}" ] && docker image inspect "$copy" >/dev/null 2>&1; then echo "$copy"
  elif docker image inspect "$1" >/dev/null 2>&1; then echo "$1"
  elif [ -n "$hub" ] && docker image inspect "$hub" >/dev/null 2>&1; then echo "$hub"
  elif [ -n "${IMAGE_MIRROR:-}" ] && docker pull -q "$copy" >/dev/null 2>&1; then echo "$copy"
  elif pull_once "$1"; then echo "$1"
  elif [ -n "$hub" ] && pull_once "$hub"; then echo "$hub"
  else echo "could not pull $1 from the mirror, ECR Public or Docker Hub" >&2; return 1
  fi
}

lang=${SERVER_LANG:-}
if [ -z "$lang" ]; then
  tar_entries=$(tar -tf "$src")
  if grep -Eq '^(\./)?server-rs/Cargo\.toml$' <<<"$tar_entries" && ! grep -Eq '^(\./)?go\.mod$' <<<"$tar_entries"; then
    lang=rust
  else
    lang=go
  fi
fi
case $lang in
  go | rust) ;;
  *) echo "build.sh: unknown SERVER_LANG '$lang' (want go or rust)" >&2; exit 2 ;;
esac

[ "$step" = programs ] || golang=$(mirrored "$golang") amazonlinux=$(mirrored "$amazonlinux")
[ "$lang" != rust ] || rust=$(mirrored "$rust")
veil_commit=$(cat "$(dirname "$0")/veil-commit")

# why: nitro-cli's packages depend on nothing built here, so they install while the rootfs builds rather than after it.
nitro=
if [ "$step" = eif ]; then
  nitro=$(docker run -d --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$out:/out" "$amazonlinux" sleep infinity)
  trap 'docker kill "$nitro" >/dev/null' EXIT
  docker exec "$nitro" dnf install -y -q "aws-nitro-enclaves-cli-$nitro_cli" "aws-nitro-enclaves-cli-devel-$nitro_cli" >/dev/null &
  installed=$!
fi

rm -rf "$out/rootfs" "$out/rootfs.tar"
if [ "$lang" = rust ]; then
  # Static aarch64-unknown-linux-musl binaries built in a fixed /build path with path remapping and stripped symbols so
  # two builds from one commit produce identical bytes on both amd64 and arm64 Docker hosts.
  docker run --rm -v "$src:/src.tar:ro" -v "$out:/out" -e VERSION="$version" -e ENVIRONMENT="$environment" -e ZIG="ziglang-$zig-py3-none-$zig_wheel" -e STEP="$step" \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" "$rust" bash -euo pipefail -c '
    mkdir -p /build /out/rootfs /cargo && tar -xf /src.tar -C /build && cd /build/server-rs
    routes=/build/routes.json
    [ -f "$routes" ] || routes=/build/server/routes.json
    export RUSTUP_TOOLCHAIN=1.97.1
    rustup target add aarch64-unknown-linux-musl >/dev/null
    read -r wheel sha256 <<<"$ZIG"
    curl -fsSL --retry 5 -o "/$wheel" "https://files.pythonhosted.org/packages/py3/z/ziglang/$wheel"
    echo "$sha256  /$wheel" | sha256sum -c --quiet
    unzip -q "/$wheel" -d /zig
    printf "#!/bin/sh\nexec /zig/ziglang/zig cc \"\$@\" -target aarch64-linux-musl\n" >/zig/cc && chmod +x /zig/cc
    export CC_aarch64_unknown_linux_musl=/zig/cc
    export CARGO_HOME=/cargo CARGO_INCREMENTAL=0 SOURCE_DATE_EPOCH=0
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld --remap-path-prefix=/build=/src --remap-path-prefix=/cargo=/cargo --remap-path-prefix=/usr/local/rustup=/rustup -C debuginfo=0 -C strip=symbols"
    # why: Cargo hashes the host rustc names into the crates that have a build script or a macro under them, and rustc orders the
    # program by those hashes, so arm64 and x86_64 would write different programs. Both name one host for the enclave build only:
    # the credentials run below compiles for the machine itself.
    printf "#!/bin/sh\n[ \"\$*\" != -vV ] || { rustc -vV | sed \"s/^host: .*/host: x86_64-unknown-linux-gnu/\"; exit; }\nexec rustc \"\$@\"\n" >/cargo/rustc && chmod +x /cargo/rustc
    [ "$STEP" != programs ] || export CARGO_PROFILE_RELEASE_OPT_LEVEL=1 CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256
    RUSTC=/cargo/rustc cargo build --release --locked --target aarch64-unknown-linux-musl -p morse-server-enclave --bin morse-worker --bin morse-enclave
    install -m 0755 target/aarch64-unknown-linux-musl/release/morse-worker /out/rootfs/worker
    install -m 0755 target/aarch64-unknown-linux-musl/release/morse-enclave /out/rootfs/enclave
    [ "$STEP" = programs ] || cargo run --locked -p morse-server-enclave --bin morse-enclave -- --credentials "$routes" >/out/credentials.txt
    chown -R "$HOST_UID:$HOST_GID" /out'
  [ "$step" != programs ] || exit 0
  docker run --rm -v "$src:/src.tar:ro" -v "$out:/out" -e VERSION="$version" -e ENVIRONMENT="$environment" -e VEIL="$veil_commit" \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" "$golang" bash -euo pipefail -c '
    mkdir /build && tar -xf /src.tar -C /build && cd /build
    routes=routes.json; [ -f "$routes" ] || routes=server/routes.json
    enclave_dir=deploy/enclave; [ -d "$enclave_dir" ] || enclave_dir=server/deploy/enclave
    export CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOFLAGS="-trimpath -buildvcs=false"
    root=/out/rootfs
    git clone -q https://github.com/Amnesic-Systems/veil /veil && git -C /veil checkout -q "$VEIL"
    (cd /veil && go build -o $root/veil-daemon ./cmd/veil-daemon)
    # veil-proxy.patch batches the host side of the tunnel and keeps its wire format. It is applied only after
    # veil-daemon is built, so the image holds what the pinned commit builds and its measurements do not move.
    git -C /veil apply "$PWD/$enclave_dir/veil-proxy.patch"
    (cd /veil && GOOS= GOARCH= go test -count=1 ./cmd/veil-proxy && go build -o /out/veil-proxy ./cmd/veil-proxy)
    install -D -m 0644 /etc/ssl/certs/ca-certificates.crt $root/etc/ssl/certs/ca-certificates.crt
    install -m 0644 "$routes" $root/routes.json
    install -m 0644 "$enclave_dir/$ENVIRONMENT.env" /out/image.env
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=posix \
      --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime -C $root -cf /out/rootfs.tar .
    sha256sum /out/rootfs.tar | cut -d" " -f1 >/out/rootfs.sha256
    chown -R "$HOST_UID:$HOST_GID" /out/rootfs /out/rootfs.tar /out/rootfs.sha256 /out/image.env /out/veil-proxy'
else
  docker run --rm -v "$src:/src.tar:ro" -v "$out:/out" -e VERSION="$version" -e ENVIRONMENT="$environment" -e VEIL="$veil_commit" \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" "$golang" bash -euo pipefail -c '
    mkdir /build && tar -xf /src.tar -C /build && cd /build
    export CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOFLAGS="-trimpath -buildvcs=false"
    root=/out/rootfs
    go build -o $root/worker ./cmd/worker
    go build -o $root/enclave ./cmd/enclave
    git clone -q https://github.com/Amnesic-Systems/veil /veil && git -C /veil checkout -q "$VEIL"
    (cd /veil && go build -o $root/veil-daemon ./cmd/veil-daemon)
    # veil-proxy.patch batches the host side of the tunnel and keeps its wire format. It is applied only after
    # veil-daemon is built, so the image holds what the pinned commit builds and its measurements do not move.
    git -C /veil apply "$PWD/deploy/enclave/veil-proxy.patch"
    (cd /veil && GOOS= GOARCH= go test -count=1 ./cmd/veil-proxy && go build -o /out/veil-proxy ./cmd/veil-proxy)
    GOOS= GOARCH= go run ./cmd/enclave --credentials routes.json >/out/credentials.txt
    install -D -m 0644 /etc/ssl/certs/ca-certificates.crt $root/etc/ssl/certs/ca-certificates.crt
    install -m 0644 routes.json $root/routes.json
    install -m 0644 deploy/enclave/$ENVIRONMENT.env /out/image.env
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=posix \
      --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime -C $root -cf /out/rootfs.tar .
    sha256sum /out/rootfs.tar | cut -d" " -f1 >/out/rootfs.sha256
    chown -R "$HOST_UID:$HOST_GID" /out/rootfs /out/rootfs.tar /out/rootfs.sha256 /out/image.env /out/veil-proxy /out/credentials.txt'
fi
echo "rootfs sha256 $(cat "$out/rootfs.sha256")"
[ "$step" = eif ] || exit 0

image=morse-enclave:$(cut -c1-16 "$out/rootfs.sha256")
settings=()
while IFS= read -r line; do settings+=(-c "ENV $line"); done <"$out/image.env"
docker import --platform linux/arm64 "${settings[@]}" \
  -c 'ENTRYPOINT ["/veil-daemon", "-app-cmd", "/enclave /worker", "-int-port", "8081", "-dns-resolver", "10.0.0.1", "-vsock-port", "1024", "-enclave-code-uri", "https://github.com/trymorse/morse-enclave"]' \
  "$out/rootfs.tar" "$image" >/dev/null
blobs=
[ "$arch" != amd64 ] || blobs="dnf install -y -q dnf-plugins-core cpio >/dev/null
  mkdir /tmp/arm64 /blobs
  cd /tmp/arm64
  dnf download -q --forcearch=aarch64 ${devel_aarch64%.rpm}
  echo '$devel_aarch64_sha256  $devel_aarch64' | sha256sum -c --quiet
  rpm2cpio $devel_aarch64 | cpio -idm --quiet
  cd usr/share/nitro_enclaves/blobs
  cp Image /blobs/bzImage
  cp Image.config /blobs/bzImage.config
  cp cmdline init nsm.ko /blobs/
  cd /
  printf '#!/bin/sh\nexec /usr/share/nitro_enclaves/blobs/linuxkit \"\$@\" --arch arm64\n' >/blobs/linuxkit
  chmod +x /blobs/linuxkit
  export NITRO_CLI_BLOBS=/blobs
  "
wait "$installed"
docker exec -e IMAGE="$image" -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" "$nitro" bash -euo pipefail -c "
  mkdir -p /tmp/artifacts
  ${blobs}NITRO_CLI_ARTIFACTS=/tmp/artifacts nitro-cli build-enclave --docker-uri \"\$IMAGE\" --output-file /out/proxy.eif >/out/measurements.json
  install -m 0755 /usr/bin/nitro-cli /usr/bin/nitro-enclaves-allocator /out/
  chown \"\$HOST_UID:\$HOST_GID\" /out/proxy.eif /out/measurements.json /out/nitro-cli /out/nitro-enclaves-allocator"
jq -c .Measurements "$out/measurements.json"
