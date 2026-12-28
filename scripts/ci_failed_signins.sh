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
PORT=22
if [ "$RUNNER_OS" = macOS ]; then
  # Remote Login cannot be switched on from a script here, so the Mac's own SSH server is started directly.
  PORT=2222
  sudo ssh-keygen -A >/dev/null
  OPTIONS=(-p $PORT -o PasswordAuthentication=yes -o KbdInteractiveAuthentication=yes -o MaxStartups=50)
  sudo /usr/sbin/sshd "${OPTIONS[@]}" -o PerSourcePenalties=no || sudo /usr/sbin/sshd "${OPTIONS[@]}"
  sleep 2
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
try() {  # perl: macOS has no "timeout" command
  perl -e 'alarm 45; exec @ARGV' ssh "$@" -n -p $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o NumberOfPasswordPrompts=1 \
      -o PubkeyAuthentication=no -o PreferredAuthentications=password -o ConnectTimeout=10 aegis-nobody@127.0.0.1 true 2>&1
}
for i in $(seq 12); do try | tail -1 & [ $((i % 4)) = 0 ] && wait; done
wait
if [ "$RUNNER_OS" = macOS ]; then
  sudo log show --last 6m --info --debug --style compact > "$RUNNER_TEMP/all.log" 2>&1; wc -l "$RUNNER_TEMP/all.log"
  echo "== lines that name the account"; grep -c aegis-nobody "$RUNNER_TEMP/all.log"; grep aegis-nobody "$RUNNER_TEMP/all.log" | cut -c1-260 | awk '!seen[substr($0,30,60)]++' | head -25
  echo "== auth words"; grep -iE "failed password|invalid user|authentication (error|fail)" "$RUNNER_TEMP/all.log" | cut -c1-240 | head -20
  echo "== who logs in sshd"; grep sshd "$RUNNER_TEMP/all.log" | grep -oE "sshd[a-z-]*\[[0-9:]+[0-9a-f]*\] [\[(][A-Za-z0-9._:]*" | sed 's/\[[^]]*\]//' | sort | uniq -c | sort -rn | head -20
  echo "== other places"; sudo grep -l aegis-nobody -r /var/log 2>/dev/null | head; sudo tail -5 /var/log/system.log; last | head -5; sw_vers
fi
exit 0
