#!/usr/bin/env bash
# Installer for the platform.
#
# Three ways in, and it works both from a checkout and from a pipe:
#
#   # from a checkout
#   ./install.sh
#
#   # straight from the internet, no clone
#   curl -fsSL https://raw.githubusercontent.com/blackfoxxx/kestrel/main/install.sh | bash
#
#   # unattended (CI, cloud-init)
#   curl -fsSL .../install.sh | bash -s -- --yes --method docker
#
# Methods:
#   docker   build the image from source and run it with compose (default)
#   release  download the prebuilt binary from GitHub Releases (no Go/Node needed)
#   local    build the binary on this machine and run it in the foreground
#
# Set KESTREL_REPO below (or pass --repo / KESTREL_REPO=) after publishing the
# repository; that is the only value this script needs to know.
set -euo pipefail

# ── identity of the published repository (edit once, after you push) ─────────
KESTREL_REPO="${KESTREL_REPO:-blackfoxxx/kestrel}"

KESTREL_DIR="${KESTREL_DIR:-./kestrel}"
METHOD="${KESTREL_METHOD:-}"
ASSUME_YES=0
VERSION=""

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
rand(){ head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

ask(){
  local prompt="$1" default="${2:-}" answer
  if [ "$ASSUME_YES" -eq 1 ] || [ ! -t 0 ]; then
    printf '%s\n' "${default}"
    return
  fi
  read -rp "$prompt${default:+ [$default]}: " answer || true
  printf '%s\n' "${answer:-$default}"
}

usage(){
  cat <<'USAGE'
Usage: install.sh [options]

  --method docker|release|local|image
                                  what to install (default: ask, or docker)
                                  image: pull the published container image
  --dir PATH                      where to put a fresh copy (default ./kestrel)
  --repo blackfoxxx/kestrel               repository to download from
  --version vX.Y.Z                release to install (default: latest)
                                  (KESTREL_RELEASE_BASE overrides the download host)
  -y, --yes                       accept defaults, never prompt
  -h, --help                      this text
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --method)  METHOD="${2:-}"; shift 2 ;;
    --dir)     KESTREL_DIR="${2:-}"; shift 2 ;;
    --repo)    KESTREL_REPO="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    -y|--yes)  ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

# ── where are we? ────────────────────────────────────────────────────────────
# Under `curl | bash` there is no script path at all, so fall back to "no
# checkout" and bootstrap one.
SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
ROOT=""
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/go.mod" ] && [ -f "$SCRIPT_DIR/docker-compose.yml" ]; then
  ROOT="$SCRIPT_DIR"
fi

# When this script runs from a checkout, the repository is already known: read
# it from origin so `./install.sh` needs no arguments after a plain git clone.
detect_repo(){
  [ "$KESTREL_REPO" = "blackfoxxx/kestrel" ] || return 0
  [ -n "$ROOT" ] && [ -d "$ROOT/.git" ] || return 0
  local url
  url="$(git -C "$ROOT" remote get-url origin 2>/dev/null || true)"
  [ -n "$url" ] || return 0
  KESTREL_REPO="$url"
  info "repository detected from origin: $KESTREL_REPO"
}
detect_repo

need_repo(){
  # The default is the real repository now, so only an empty or clearly
  # unfilled placeholder value is an error. Rejecting the default made the
  # documented one-line install (`curl … | bash`) die before doing anything.
  case "$KESTREL_REPO" in
    ""|*"<"*|*">"*|*OWNER/REPO*|*your-user/your-repo*)
      die "no repository configured.
  Pass it once:   ... | bash -s -- --repo blackfoxxx/kestrel
  Or set KESTREL_REPO=blackfoxxx/kestrel in the environment,
  or change the KESTREL_REPO default at the top of install.sh." ;;
  esac
}

# Accept "owner/repo" (GitHub), a full git URL, or a local path. The last two
# make forks, self-hosted mirrors and offline testing work unchanged.
REPO_SLUG="$KESTREL_REPO"
case "$REPO_SLUG" in
  https://github.com/*|http://github.com/*) REPO_SLUG="${REPO_SLUG#*github.com/}" ;;
  git@github.com:*)                        REPO_SLUG="${REPO_SLUG#git@github.com:}" ;;
esac
REPO_SLUG="${REPO_SLUG%.git}"

clone_url(){
  case "$KESTREL_REPO" in
    *://*|/*|./*|../*) printf '%s' "$KESTREL_REPO" ;;
    *) printf 'https://github.com/%s.git' "$KESTREL_REPO" ;;
  esac
}

have(){ command -v "$1" >/dev/null 2>&1; }

dl(){
  # dl URL OUTFILE
  if have curl; then curl -fL --retry 3 --retry-delay 2 -o "$2" "$1"
  elif have wget; then wget -qO "$2" "$1"
  else die "need curl or wget to download files"
  fi
}

unpack_zip(){
  # unpack_zip ARCHIVE DEST
  if have unzip; then unzip -q -o "$1" -d "$2"
  elif have python3; then python3 -m zipfile -e "$1" "$2"
  elif have busybox; then busybox unzip -q -o "$1" -d "$2"
  else die "need unzip (or python3) to unpack the release"
  fi
}

# ── docker environment check / auto-install ─────────────────────────────────
ensure_docker(){
  if have docker && docker compose version >/dev/null 2>&1; then
    ok "docker and docker compose detected"; return
  fi
  warn "docker / docker compose not detected"
  case "$(uname -s)" in
    Linux)
      if [ "$(ask 'Install Docker automatically? (y/n)' y)" = y ]; then
        have curl || die "need curl to install Docker"
        curl -fsSL https://get.docker.com | sh
        if have sudo && [ "$(id -u)" -ne 0 ]; then sudo usermod -aG docker "$USER" || true; fi
        ok "Docker installed (a re-login may be needed for the group change)"
      else
        die "install docker yourself and retry"
      fi ;;
    Darwin) die "on macOS install Docker Desktop: https://www.docker.com/products/docker-desktop/" ;;
    *)      die "install docker yourself and retry" ;;
  esac
}

# ── fetch the source tree (needed by docker/local, and by nothing else) ─────
fetch_source(){
  need_repo
  if [ -f "$KESTREL_DIR/go.mod" ]; then
    ok "reusing existing checkout at $KESTREL_DIR"
    ROOT="$(cd "$KESTREL_DIR" && pwd)"
    return
  fi
  mkdir -p "$(dirname "$KESTREL_DIR")"
  if have git; then
    info "cloning $(clone_url) → $KESTREL_DIR"
    git clone --depth 1 "$(clone_url)" "$KESTREL_DIR"
  else
    local branch tmp
    tmp="$(mktemp -d)"
    for branch in main master; do
      if dl "https://codeload.github.com/${REPO_SLUG}/tar.gz/refs/heads/${branch}" "$tmp/src.tgz" 2>/dev/null; then
        info "downloading the ${branch} tarball"
        mkdir -p "$KESTREL_DIR"
        tar -xzf "$tmp/src.tgz" -C "$KESTREL_DIR" --strip-components=1
        break
      fi
    done
    rm -rf "$tmp"
    [ -f "$KESTREL_DIR/go.mod" ] || die "could not download ${KESTREL_REPO}"
  fi
  ROOT="$(cd "$KESTREL_DIR" && pwd)"
  ok "source tree at $ROOT"
}

# ── 1) all-docker ───────────────────────────────────────────────────────────
ensure_env(){
  if [ ! -f .env ]; then
    cp .env.example .env
    local pw
    pw="$(ask 'Postgres password (Enter = random)' "$(rand)")"
    # Written with awk so a password containing / & | " \ is safe.
    awk -v pw="$pw" 'BEGIN{FS=OFS="="} $1=="POSTGRES_PASSWORD"{print $1,pw; next} {print}' \
      .env > .env.tmp && mv .env.tmp .env
    ok ".env generated"
  else
    info "reusing existing .env"
  fi
}

install_docker(){
  ensure_docker
  [ -n "$ROOT" ] || fetch_source
  cd "$ROOT"
  ensure_env
  info "building the image and starting (first build takes a few minutes)"
  docker compose up -d --build
  ok "started → http://localhost:${KESTREL_HTTP_PORT:-8787}"
  info "logs:    docker compose logs -f server"
  info "stop:    docker compose down"
}

# ── 4) published container image ────────────────────────────────────────────
install_image(){
  need_repo
  ensure_docker
  [ -n "$ROOT" ] || fetch_source
  cd "$ROOT"
  local image
  case "$REPO_SLUG" in
    */*) image="ghcr.io/${REPO_SLUG,,}" ;;
    *)   die "the image method needs owner/repo, not a local path" ;;
  esac
  image="${KESTREL_IMAGE:-${image}:${VERSION:-latest}}"
  info "pulling $image"
  docker pull "$image" || die "could not pull $image
  Has a release been published? Use --method docker to build from source instead."
  ensure_env
  info "starting from the pulled image (no build)"
  KESTREL_IMAGE="$image" docker compose up -d --no-build
  ok "started → http://localhost:${KESTREL_HTTP_PORT:-8787}"
  info "logs:    docker compose logs -f server"
  info "stop:    docker compose down"
}

# ── 2) prebuilt release ─────────────────────────────────────────────────────
install_release(){
  need_repo
  local os arch url tmp found
  case "$(uname -s)" in
    Linux)  os=linux ;;
    Darwin) os=darwin ;;
    *) die "no prebuilt binary for $(uname -s); use --method local or docker" ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64)  arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "no prebuilt binary for $(uname -m); use --method local or docker" ;;
  esac
  # Override the base to install from an internal mirror or an air-gapped copy.
  local base="${KESTREL_RELEASE_BASE:-https://github.com/${REPO_SLUG}/releases}"
  if [ -n "$VERSION" ]; then
    url="${base}/download/${VERSION}/kestrel-${os}-${arch}.zip"
  else
    url="${base}/latest/download/kestrel-${os}-${arch}.zip"
  fi

  tmp="$(mktemp -d)"
  info "downloading $url"
  dl "$url" "$tmp/release.zip" || die "download failed — does the release publish kestrel-${os}-${arch}.zip?"
  mkdir -p "$KESTREL_DIR"
  unpack_zip "$tmp/release.zip" "$KESTREL_DIR"
  # The archive contains one directory with the version in its name.
  found="$(find "$KESTREL_DIR" -maxdepth 3 -type f -name kestrel -perm -u+x 2>/dev/null | head -1)"
  [ -n "$found" ] || die "the archive did not contain a kestrel binary"
  ROOT="$(cd "$(dirname "$found")" && pwd)"
  rm -rf "$tmp"
  ok "installed → $ROOT"
  info "next: $ROOT/start.sh    (or see $ROOT/config.example.json to point it at Postgres)"
}

# ── 3) build and run locally ────────────────────────────────────────────────
install_local(){
  [ -n "$ROOT" ] || fetch_source
  cd "$ROOT"

  echo "Database setup:"
  echo "  1) Connect to an existing PostgreSQL (or one you run yourself)"
  echo "  2) Start a PostgreSQL container with Docker (requires docker)"
  local host port user pass dbname ssl
  case "$(ask 'Choose' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask 'Postgres password (Enter = random)' "$(rand)")"
      docker run -d --name kestrel-pg -p "${KESTREL_PG_PORT:-5432}:5432" \
        -e POSTGRES_USER=kestrel -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=kestrel \
        -v kestrel-pg:/var/lib/postgresql/data postgres:16-alpine
      host=127.0.0.1; port="${KESTREL_PG_PORT:-5432}"
      user=kestrel; pass="$pw"; dbname=kestrel; ssl=disable ;;
    *)
      host="$(ask 'Database host' 127.0.0.1)"
      port="$(ask 'Port' 5432)"
      user="$(ask 'User' kestrel)"
      pass="$(ask 'Password' '')"
      dbname="$(ask 'Database name' kestrel)"
      ssl="$(ask 'sslmode (disable/require)' disable)" ;;
  esac
  case "$port" in (*[!0-9]*|'') die "port must be a number: $port" ;; esac

  # config.json, with every string JSON-escaped (a password may hold " or \)
  jq_hesc(){ local s="$1"; s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; printf '"%s"' "$s"; }
  cat > config.json <<JSON
{
  "database": {
    "host": $(jq_hesc "$host"),
    "port": $port,
    "user": $(jq_hesc "$user"),
    "password": $(jq_hesc "$pass"),
    "dbname": $(jq_hesc "$dbname"),
    "sslmode": $(jq_hesc "$ssl")
  }
}
JSON
  ok "config.json written"

  have go || die "Go is required to build: https://go.dev/dl/ (or use --method release)"
  ok "Go: $(go version)"

  if have npm; then
    info "building the frontend (npm ci takes a minute)"
    ( cd web && npm ci --no-audit --no-fund && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "compiling the single binary"
    CGO_ENABLED=0 go build -tags embedui -trimpath -o kestrel ./cmd/kestrel
  else
    warn "npm not found: building without the embedded frontend"
    CGO_ENABLED=0 go build -o kestrel ./cmd/kestrel
  fi
  ok "built → $ROOT/kestrel"
  info "starting (Ctrl-C to stop)"
  exec ./kestrel
}

# ── choose ──────────────────────────────────────────────────────────────────
if [ -z "$METHOD" ]; then
  echo "=============================="
  echo "  Install"
  echo "  1) Docker (build from source, recommended)"
  echo "  2) Prebuilt release binary"
  echo "  3) Build and run locally"
  echo "  4) Pull the published container image"
  echo "=============================="
  case "$(ask 'Choose' 1)" in
    1) METHOD=docker ;; 2) METHOD=release ;; 3) METHOD=local ;; 4) METHOD=image ;;
    *) die "invalid choice" ;;
  esac
fi

case "$METHOD" in
  docker)  install_docker ;;
  release) install_release ;;
  local)   install_local ;;
  image)   install_image ;;
  *) die "unknown method: $METHOD (docker|release|local|image)" ;;
esac
