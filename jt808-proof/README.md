# jt808-proof

A read-only harness for JT/T 808 (MDVR and dashcam) units on a Traccar server: builds and parses JT/T 808
frames, replays them to a local Traccar listener, and reads a Traccar API or log by counts only (per-alarm
arrival delay, batch repeats, clock-suspect rows). It never prints a payload, a coordinate or an identifier
beyond its last four digits.

Run:

    python3 jt808-proof.py read --url http://127.0.0.1:8082 --last4 NNNN --latency
    python3 jt808-proof.py log < tracker-server.log
    python3 jt808-proof.py --help

Self-test (synthetic frames, no network):

    python3 jt808-proof.py --self-test [--samples Jt808ProtocolDecoderTest.java]

With `--samples` it also decodes and re-encodes every frame of Traccar's own decoder test file.

Needs: Python 3.9 or later, standard library only; `TRACCAR_EMAIL` and `TRACCAR_PASSWORD` in the environment for
API reads. `env --compose <file>` reads the Traccar keys of a compose file; the default paths in
the help text are the source repository's.
