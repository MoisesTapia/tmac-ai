# Docker Compose Example — TMAC v2.0.2

Two Compose files: one insecure (triggers findings), one hardened.

## Scan

```bash
# Scan the insecure stack
tmac compose --dir . --report html --diagram

# Verify the secure stack passes
tmac compose --dir . --fail-on critical --no-color
```

## Expected findings on docker-compose.yml

| Service | Rule IDs |
|---|---|
| webapp | DC-PRIV-001, DC-VOL-003, DC-NET-001, DC-NET-002, DC-SEC-001, DC-SEC-011, DC-IMG-001, DC-RES-001 |
| db | DC-NET-003, DC-SEC-010 |
| monitor | DC-NS-001, DC-NS-002, DC-VOL-001, DC-CONF-002, DC-IMG-001 |

The `docker-compose.secure.yml` should produce **0 Critical or High findings**.
