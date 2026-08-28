#!/usr/bin/env bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BUILD="$ROOT/build"
INSTALL=0
CLEAN=0
for arg in "$@"; do
  case "$arg" in
    --install) INSTALL=1 ;;
    --clean) CLEAN=1 ;;
    --help|-h)
      cat <<USAGE
SwitchGhost 0.6.0 build helper
Usage: ./build.sh [--clean] [--install]

Builds the C++ core, full CLI and Qt6 hacker-style GUI.
Offline PCAP analysis uses tshark at runtime when installed.
CTF Lab can optionally use tcpdump for evidence capture.
The helper attempts to install missing dependencies on supported package managers.
USAGE
      exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

have(){ command -v "$1" >/dev/null 2>&1; }
as_root(){ if [ "$(id -u)" -eq 0 ]; then "$@"; elif have sudo; then sudo "$@"; else echo "Need root/sudo to install dependencies: $*" >&2; return 1; fi; }

OS="$(uname -s 2>/dev/null || echo unknown)"
echo "[SwitchGhost] detected OS: $OS"

install_deps_linux(){
  if have apt-get; then
    as_root apt-get update
    as_root apt-get install -y build-essential cmake ninja-build pkg-config qt6-base-dev libssl-dev curl openssl
  elif have dnf; then
    as_root dnf install -y gcc-c++ cmake ninja-build pkgconf-pkg-config qt6-qtbase-devel openssl-devel curl
  elif have yum; then
    as_root yum install -y gcc-c++ cmake ninja-build pkgconfig qt6-qtbase-devel openssl-devel curl
  elif have pacman; then
    as_root pacman -Sy --needed --noconfirm base-devel cmake ninja pkgconf qt6-base openssl curl
  elif have zypper; then
    as_root zypper --non-interactive install gcc-c++ cmake ninja pkg-config qt6-base-devel libopenssl-devel curl
  elif have slackpkg; then
    echo "[SwitchGhost] Slackware detected. Attempting dependency install through slackpkg."
    as_root slackpkg -batch=on -default_answer=y install gcc gcc-g++ cmake ninja pkg-config qt6 openssl curl || true
  else
    echo "No supported Linux package manager found." >&2
    echo "Install: C++17 compiler, cmake, pkg-config, Qt6 Core/Widgets/Concurrent development files, OpenSSL development files, curl, openssl. tshark is optional but required for offline PCAP analysis." >&2
    exit 3
  fi
}

need_deps=0
have cmake || need_deps=1
have pkg-config || need_deps=1
have c++ || have g++ || have clang++ || need_deps=1
if ! pkg-config --exists openssl 2>/dev/null; then need_deps=1; fi
if ! pkg-config --exists Qt6Widgets 2>/dev/null; then need_deps=1; fi

if [ "$need_deps" -eq 1 ]; then
  case "$OS" in
    Linux) install_deps_linux ;;
    FreeBSD)
      if have pkg; then as_root pkg install -y cmake ninja pkgconf qt6-base openssl curl; else echo "FreeBSD pkg is required." >&2; exit 3; fi
      ;;
    Darwin)
      if have brew; then brew install cmake ninja pkg-config qt openssl@3 curl || true; else echo "Homebrew is required for automatic macOS dependency setup." >&2; exit 3; fi
      ;;
    *) echo "Unsupported OS for automatic dependency installation: $OS" >&2; exit 3 ;;
  esac
fi

if [ "$CLEAN" -eq 1 ]; then rm -rf "$BUILD"; fi
mkdir -p "$BUILD"

GEN=""
if have ninja; then GEN="-G Ninja"; fi
EXTRA=()
if [ "$OS" = Darwin ] && have brew; then
  QT_PREFIX="$(brew --prefix qt 2>/dev/null || true)"
  OPENSSL_PREFIX="$(brew --prefix openssl@3 2>/dev/null || true)"
  PREFIXES=()
  [ -n "$QT_PREFIX" ] && PREFIXES+=("$QT_PREFIX")
  [ -n "$OPENSSL_PREFIX" ] && PREFIXES+=("$OPENSSL_PREFIX")
  if [ "${#PREFIXES[@]}" -gt 0 ]; then
    IFS=';' read -r -a _dummy <<< ""
    EXTRA+=("-DCMAKE_PREFIX_PATH=$(IFS=';'; echo "${PREFIXES[*]}")")
  fi
fi

# shellcheck disable=SC2086
cmake -S "$ROOT" -B "$BUILD" $GEN -DCMAKE_BUILD_TYPE=Release -DSWITCHGHOST_BUILD_GUI=ON -DSWITCHGHOST_BUILD_TESTS=ON "${EXTRA[@]}"
cmake --build "$BUILD" --parallel
ctest --test-dir "$BUILD" --output-on-failure

if [ ! -x "$BUILD/switchghost" ] && [ ! -x "$BUILD/switchghost.exe" ]; then
  echo >&2
  echo "ERROR: Qt6 GUI target was not produced." >&2
  echo "Verify Qt6 Core/Widgets/Concurrent development packages are installed, then rerun ./build.sh --clean" >&2
  exit 4
fi

echo
if ! have tshark; then echo "[SwitchGhost] note: tshark not found; PCAP LAB will report it as an optional runtime dependency."; fi
if ! have tcpdump; then echo "[SwitchGhost] note: tcpdump not found; CTF LAB can still run but optional evidence PCAP capture will be unavailable."; fi

echo "[SwitchGhost] build complete"
echo "  GUI: $BUILD/switchghost"
echo "  CLI: $BUILD/switchghost-cli"

if [ "$INSTALL" -eq 1 ]; then
  as_root cmake --install "$BUILD"
  echo "[SwitchGhost] installed to the CMake prefix (normally /usr/local/bin)."
fi
