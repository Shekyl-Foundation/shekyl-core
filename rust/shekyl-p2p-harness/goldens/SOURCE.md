Recorded from the epee host at `88a202195`. That commit contains the
deadline clocks (`0ca144aa0`, `45929ffcf`).

Each seed is two transcripts, `seed-<n>-peer.txt` and `seed-<n>-host.txt`.
The first line is the transcript version. The fields are the parity
scope: wire bytes and the session outcome. Events are omitted. A
send-over suffix past the script's handshake response is omitted.
The six deferred invariants are not transcript fields.
The files are the Levin bytes inside the channel, so the Noise flip
(Rick, 2026-11-23) leaves them unchanged.

Seed 11 (`SizeCompact`) sends a compact block at its cap. That cap moves
with the tip's section bound (`SO-D12u`, Rick, 2026-12-12: the section
limit replaces the fixed 100 MB packet limit), and the seam host keeps no
chain, so it is the cap at empty sections (`TipCaps::of_empty_sections`).
Its two files were re-recorded from the seam (`record-goldens`) when the
cap moved; every other seed is unchanged.
