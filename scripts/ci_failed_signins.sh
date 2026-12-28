#!/usr/bin/env bash
# For the automated checks only, on GitHub's own throwaway machines: twelve wrong passwords for an
# account that does not exist, so the sensor has real records from the operating system to read.
set -u
if [ "${CI:-}" != "true" ]; then echo "This script only runs on GitHub's test machines."; exit 1; fi
if [ "$RUNNER_OS" = Windows ]; then
  for i in $(seq 12); do MSYS_NO_PATHCONV=1 net use '\\127.0.0.1\IPC$' "wrong-password-$i" /user:aegis-nobody >/dev/null 2>&1; done
  powershell -Command "(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 50 -ErrorAction SilentlyContinue | Measure-Object).Count"
  exit 0
fi
if [ "$RUNNER_OS" = macOS ]; then
  sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist 2>&1 || true
else
  echo "PasswordAuthentication yes" | sudo tee /etc/ssh/sshd_config.d/00-aegis-test.conf >/dev/null  # these machines accept keys only
  sudo systemctl restart ssh || { sudo apt-get install -y -qq openssh-server >/dev/null && sudo systemctl start ssh; }
fi
if [ "$RUNNER_OS" = Linux ]; then
  # OpenSSH itself stops answering an address after a few failures; this test needs all twelve.
  echo "PerSourcePenalties no" | sudo tee -a /etc/ssh/sshd_config.d/00-aegis-test.conf >/dev/null
  sudo sshd -t 2>/dev/null || sudo sed -i '/PerSourcePenalties/d' /etc/ssh/sshd_config.d/00-aegis-test.conf
  sudo systemctl restart ssh
fi
printf '#!/bin/sh\necho wrong-password\n' > "$RUNNER_TEMP/ask"; chmod +x "$RUNNER_TEMP/ask"
export SSH_ASKPASS="$RUNNER_TEMP/ask" SSH_ASKPASS_REQUIRE=force DISPLAY=:0
for i in $(seq 12); do
  # perl: macOS has no "timeout" command
  perl -e 'alarm 20; exec @ARGV' ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o NumberOfPasswordPrompts=1 \
      -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive -o ConnectTimeout=5 aegis-nobody@127.0.0.1 true 2>&1 | tail -1
done
if [ "$RUNNER_OS" = macOS ]; then
  perl -e 'alarm 20; exec @ARGV' ssh -v -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o NumberOfPasswordPrompts=1 -o PubkeyAuthentication=no aegis-nobody@127.0.0.1 true 2>&1 | tail -25
  sudo launchctl print system/com.openssh.sshd 2>&1 | head -20; sudo lsof -nP -iTCP:22 -sTCP:LISTEN
  log show --last 8m --style compact --predicate 'process BEGINSWITH "sshd"' 2>&1 | tail -40
fi
exit 0
