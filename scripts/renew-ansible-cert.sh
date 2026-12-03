#!/usr/bin/env bash
set -euo pipefail

GATEWAY="mohamad@10.10.10.20"
BOOTSTRAP_KEY="$HOME/.ssh/id_ed25519_sna12"
CERT="$HOME/.ssh/sna12_ansible_ed25519-cert.pub"

echo "Signing a new 15-minute SSH certificate on Gateway..."

ssh -tt -o IdentitiesOnly=yes \
  -i "$BOOTSTRAP_KEY" "$GATEWAY" \
  'sudo ssh-keygen \
    -s /etc/sna12/ssh-ca/user_ca \
    -I "sna12-ansible-$(date +%s)" \
    -n sna12-test \
    -V -1m:+15m \
    -z "$(date +%s)" \
    -O clear \
    -O permit-pty \
    -O source-address=10.10.10.20/32 \
    /home/mohamad/.ssh/sna12_ansible_ed25519.pub \
    && sudo chown mohamad:mohamad \
    /home/mohamad/.ssh/sna12_ansible_ed25519-cert.pub'

echo "Downloading signed certificate..."

scp -i "$BOOTSTRAP_KEY" \
  "$GATEWAY:/home/mohamad/.ssh/sna12_ansible_ed25519-cert.pub" \
  "$CERT"

ssh-keygen -Lf "$CERT"

echo "Certificate renewal completed."
