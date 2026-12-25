#!/bin/sh
# standin-worker.sh: a stand-in for agent.ps1 (crates/rdp-tools/resources/agent.ps1) in the xrdp test container. Test
# code only: Windows is not available to the tests, so this POSIX shell script keeps the worker's file protocol on the
# redirected drive, and the application's side of the protocol (tmux_rdp_exec, the worker start, the heartbeat checks)
# is tested against it. The test driver puts it on the session's share and starts it by typing into the session's
# terminal:  nohup sh ~/thinclient_drives/ai/standin-worker.sh >/dev/null 2>&1 &
#
# The protocol, as in agent.ps1 (names: crates/rdp-tools/src/worker.rs):
#   - the generation is read from agent.gen at start; the worker ends when the file holds another value (or "stop"),
#     checked every 3 s; with another value its heartbeat ends at once, also while a job runs;
#   - a heartbeat "<epoch_s> <generation> <pid> idle|busy:<id>" is rewritten in agent.alive every second by a
#     separate loop, also while a job runs, and "0000000000 <generation> <pid> exit" at the end;
#   - new lines of the ledger queue.txt are read every 300 ms from where the ledger was at start; the directory
#     queue/ is listed every 5 s as a fallback;
#   - a ledger line is "<id> <generation>"; a job is claimed by renaming queue/<id>.<generation>.job to queue/<id>.ps1
#     (only of its own generation; a missing .job is skipped: removed by the application after its time limit, or
#     claimed by another worker);
#   - the output goes to <id>.out and the exit code to <id>.done, each with a UTF-8 BOM and CRLF as PowerShell's
#     Out-File -Encoding utf8 writes them.
# Differences, deliberate for a stand-in: a job is a PowerShell script with the application's preamble and epilogue
# lines; they are dropped and the rest runs with sh in a child shell (agent.ps1 dot-sources it into its own scope, so
# state survives between jobs; here it does not). The ledger is read by line count instead of byte offset. The
# application's own scripts (their first line is "# partnerit:<name>") are done with openssl: the key, the password into
# the file $PS_VARS/<variable> (the stand-in of a PowerShell variable, for the tests to look at), its removal.
share=$(cd "$(dirname "$0")" && pwd)
q="$share/queue"
ledger="$share/queue.txt"
genf="$share/agent.gen"
alive="$share/agent.alive"
# For the test of a start that got lost: this one does nothing, the next one runs.
if [ -e "$share/standin-no-start" ] && [ ! -e /tmp/partnerit-rdp/lost-start ]; then
  mkdir -p /tmp/partnerit-rdp && : > /tmp/partnerit-rdp/lost-start
  exit 0
fi
run="/tmp/partnerit-rdp/standin.$$"
mkdir -p "$run"
gen=$(head -n1 "$genf" 2>/dev/null | tr -d '\r')
[ -n "$gen" ] || gen=0
echo idle > "$run/state"

PS_VARS="$run/vars"
export PS_VARS
mkdir -p "$PS_VARS"

beat() { printf '%s %s %s %s\n' "$1" "$gen" "$$" "$2" > "$alive" 2>/dev/null; }
# The heartbeat in its own loop: the main loop can be busy with a job for minutes. It ends without a last word when
# another worker was started: the file is that one's.
(
  while [ -f "$run/state" ]; do
    cur=$(head -n1 "$genf" 2>/dev/null | tr -d '\r')
    [ -n "$cur" ] && [ "$cur" != "$gen" ] && [ "$cur" != stop ] && exit 0
    beat "$(date +%s)" "$(cat "$run/state" 2>/dev/null)"
    sleep 1
  done
  beat 0000000000 exit
) &
beater=$!

pos=$(wc -l < "$ledger" 2>/dev/null || echo 0)
gen_at=0
scan_at=0

# own_script SCRIPT: what the application's own scripts do and print. Fails when SCRIPT is not one of them.
own_script() {
  what=$(sed -n 's/^# partnerit:\([a-z]*\).*/\1/p' "$1" | head -n1)
  case "$what" in
    key)
      openssl genrsa -out "$run/key" 3072 2>/dev/null
      printf 'PARTNERIT-KEY\nAQAB\n'
      # The external printf: the shell's own has no \x.
      /usr/bin/printf "$(openssl rsa -in "$run/key" -noout -modulus 2>/dev/null | sed -e 's/^Modulus=//' -e 's/../\\x&/g')" | base64 -w 100
      printf 'PARTNERIT-END\n' ;;
    password)
      name=$(sed -n 's/^# partnerit:password //p' "$1")
      sed -n "s/.*FromBase64String('\([^']*\)'), .true.*/\1/p" "$1" | base64 -d > "$run/sealed"
      if openssl pkeyutl -decrypt -inkey "$run/key" -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha1 -in "$run/sealed" -out "$PS_VARS/$name"; then
        echo PARTNERIT-SET
      else
        echo 'PARTNERIT-FAILED CryptographicException'
      fi
      rm -f "$run/key" ;;
    clean)
      # A test that needs a worker which does not confirm the removal.
      [ -e "$share/standin-no-clean" ] && return 0
      rm -f "$run/key" "$PS_VARS"/*
      sed -n 's/^"PARTNERIT-CLEAN \([0-9a-f]*\) .*/PARTNERIT-CLEAN \1 0/p' "$1" ;;
    *) return 1 ;;
  esac
}

run_job() {
  id=$1
  mv "$q/$id.$gen.job" "$q/$id.ps1" 2>/dev/null || return 0
  echo "busy:$id" > "$run/state"
  sed -e '1s/^\xEF\xBB\xBF//' -e 's/\r$//' "$q/$id.ps1" \
    | grep -v -e '^\$ErrorActionPreference = ' -e '^\$ProgressPreference = ' -e '^\$global:__airc = ' > "$run/job.sh"
  if own_script "$run/job.sh" > "$run/out" 2>&1; then
    rc=0
  else
    sh "$run/job.sh" > "$run/out" 2>&1
    rc=$?
  fi
  { printf '\357\273\277'; sed 's/$/\r/' "$run/out"; } > "$share/$id.out"
  printf '\357\273\277%s\r\n' "$rc" > "$share/$id.done"
  echo idle > "$run/state"
}

while :; do
  now=$(date +%s)
  if [ $((now - gen_at)) -ge 3 ]; then
    gen_at=$now
    cur=$(head -n1 "$genf" 2>/dev/null | tr -d '\r')
    [ -n "$cur" ] && [ "$cur" != "$gen" ] && break
  fi
  ids=""
  n=$(wc -l < "$ledger" 2>/dev/null || echo "$pos")
  if [ "$n" -gt "$pos" ]; then
    ids=$(sed -n "$((pos + 1)),${n}p" "$ledger" | tr -d '\r' | sed -n "s/ $gen\$//p")
    pos=$n
  elif [ $((now - scan_at)) -ge 5 ]; then
    # Fallback: jobs whose id did not arrive through the ledger.
    scan_at=$now
    ids=$(ls "$q" 2>/dev/null | sed -n "s/\.$gen\.job\$//p" | sort)
  fi
  if [ -z "$ids" ]; then
    sleep 0.3
    continue
  fi
  for id in $ids; do
    run_job "$id"
  done
done
rm -f "$run/state"
wait "$beater" 2>/dev/null
rm -rf "$run"
