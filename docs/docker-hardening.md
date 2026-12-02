# KòbòGuard AI — Docker & Production Hardening Specification

Implements every pillar of `@AskYoshik`'s *Docker in 5 Pages*:

1. **Multi-Stage Standalone Image (`Dockerfile`):**
   - Pinned `node:22.14-bookworm-slim` base (no floating `:latest`).
   - Copies `package.json` + `package-lock.json` *before* source code with BuildKit `RUN --mount=type=cache,target=/root/.npm` for fast cached CI builds.
   - Uses Next.js `output: "standalone"` so compilers, TypeScript, Vitest, and build caches stay in `builder` and never ship in `runner`.
2. **Least-Privilege Runtime & Read-Only Root (`docker-compose.yml`):**
   - Runs as dedicated non-root `USER koboguard` (`uid 10001`, `/usr/sbin/nologin`).
   - Drops all Linux capabilities (`cap_drop: ["ALL"]`) and sets `no-new-privileges:true`.
   - Mounts root filesystem `read_only: true`, pairing bounded RAM `tmpfs` (`/tmp:size=64m`, `/run/secrets:size=16m`) with named volume `koboguard-cti-data:/var/lib/koboguard` for native I/O persistence across container recreates.
   - Never mounts `/var/run/docker.sock`; injects `.env.local` secrets strictly at runtime.
3. **Network Isolation, Zero-Drop `SIGTERM` Drain & Log Hygiene:**
   - Isolated user-defined bridge network (`koboguard-net`) + localhost port bind (`127.0.0.1:3005:3005`) so host UFW rules are respected.
   - JSON exec `CMD ["node", "server.js"]` delivers `SIGTERM` directly to Node PID 1; `lib/observability.ts` flips `/api/health` to `503 draining` while in-flight requests finish within `stop_grace_period: 10s`.
   - Streams structured JSON logs to `stdout`/`stderr` with `json-file` rotation (`max-size: 50m`, `max-file: 3`) and cgroup caps (`mem_limit: 512m`, `cpus: 1.0`).
