#!/usr/bin/env bash
#
# Sign a Cygnus release bundle, or verify one.
#
# WHY THIS IS NOT IN CI
#
# Cygnus runs as root on the control plane and can dispatch approved actions
# to every monitored server. A signing key in GitHub Secrets would mean that
# compromising the repository is enough to produce a release the fleet
# accepts — the exact outcome the signature exists to prevent. So the key
# lives on your machine and nowhere else, and a malicious release needs both
# the repository and your laptop.
#
# Uses ssh-keygen's signature mode rather than GPG or minisign: nothing to
# install, it is already on every host that runs sshd, and the same binary
# verifies on the server.
#
# USAGE
#
#   scripts/sign-release.sh --init                 create the signing key
#   scripts/sign-release.sh cygnus-v0.9.3.tar.gz   sign a bundle
#   scripts/sign-release.sh --verify cygnus-v0.9.3.tar.gz
#
# The key path can be overridden with CYGNUS_RELEASE_KEY.

set -euo pipefail

KEY="${CYGNUS_RELEASE_KEY:-$HOME/.ssh/cygnus_release}"
NAMESPACE="cygnus-release"
ALLOWED="$(dirname "$0")/../deploy/allowed_signers"

die() { echo "error: $*" >&2; exit 1; }

# -Y arrived in OpenSSH 8.2. AlmaLinux 8 ships 8.0, so this is worth saying
# plainly rather than failing with an unhelpful usage message.
ssh-keygen -Y sign 2>&1 | grep -q "no such option\|unknown option" \
  && die "this ssh-keygen has no -Y (needs OpenSSH 8.2+); got: $(ssh -V 2>&1)"

case "${1:-}" in
  --init)
    [[ -e "$KEY" ]] && die "$KEY already exists — refusing to overwrite a signing key"
    ssh-keygen -t ed25519 -f "$KEY" -C "cygnus-release"
    IDENTITY="${CYGNUS_RELEASE_IDENTITY:-cygnus-release}"
    mkdir -p "$(dirname "$ALLOWED")"
    printf '%s %s\n' "$IDENTITY" "$(cat "$KEY.pub")" >> "$ALLOWED"
    echo
    echo "Signing key:      $KEY          (never copy this anywhere)"
    echo "Public half:      $KEY.pub"
    echo "Added to:         $ALLOWED"
    echo
    echo "Commit deploy/allowed_signers. The installer on each control plane"
    echo "verifies against it, so a bundle signed by any other key is refused."
    ;;

  --verify)
    BUNDLE="${2:?usage: $0 --verify <bundle.tar.gz>}"
    [[ -r "$BUNDLE"      ]] || die "cannot read $BUNDLE"
    [[ -r "$BUNDLE.sig"  ]] || die "no signature at $BUNDLE.sig"
    [[ -r "$ALLOWED"     ]] || die "no allowed_signers at $ALLOWED"
    IDENTITY="${CYGNUS_RELEASE_IDENTITY:-cygnus-release}"
    ssh-keygen -Y verify -f "$ALLOWED" -I "$IDENTITY" \
               -n "$NAMESPACE" -s "$BUNDLE.sig" < "$BUNDLE"
    echo "OK: $BUNDLE carries a good signature from '$IDENTITY'"
    ;;

  "" | -h | --help)
    sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
    ;;

  *)
    BUNDLE="$1"
    [[ -r "$BUNDLE" ]] || die "cannot read $BUNDLE"
    [[ -r "$KEY"    ]] || die "no signing key at $KEY — run: $0 --init"

    # Check the digest alongside the bundle if CI published one, so a
    # truncated download is caught before it is blessed with a signature.
    if [[ -r "$BUNDLE.sha256" ]]; then
      echo "verifying published digest..."
      sha256sum -c "$BUNDLE.sha256"
    else
      echo "note: no $BUNDLE.sha256 next to the bundle; signing without that check"
    fi

    ssh-keygen -Y sign -f "$KEY" -n "$NAMESPACE" "$BUNDLE"
    echo
    echo "Signed: $BUNDLE.sig"
    echo "Ship the bundle AND the .sig together. The installer must refuse"
    echo "a bundle whose signature is absent or does not verify."
    ;;
esac
