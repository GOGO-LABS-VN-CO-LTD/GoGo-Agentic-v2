ARG NODE_BASE
FROM ${NODE_BASE} AS egress
RUN addgroup -g 10001 agent && adduser -D -u 10001 -G agent agent \
 && mkdir -p /run/egress && chown 10001:10001 /run/egress
COPY src/launcher/pins.ts src/launcher/egress.ts src/launcher/container-entry.ts src/launcher/claude-token.ts /opt/agent/
USER 10001:10001
ENTRYPOINT ["node", "--disable-warning=ExperimentalWarning", "--experimental-strip-types", "/opt/agent/container-entry.ts"]

FROM egress AS agent
LABEL gogo.v2.pre-turn-auth="v1"
ARG CODEX_CLI
ARG CLAUDE_CLI
USER root
RUN node --experimental-strip-types --input-type=module -e 'import { CODEX_CLI, CLAUDE_CLI } from "/opt/agent/pins.ts"; if (process.env.CODEX_CLI !== CODEX_CLI || process.env.CLAUDE_CLI !== CLAUDE_CLI) throw new Error("agent_cli_pin_mismatch");' \
 && apk add --no-cache tini coreutils git ripgrep ca-certificates libgcc libstdc++ gcompat \
 && npm install --global --no-audit --no-fund "@openai/codex@${CODEX_CLI}" "@anthropic-ai/claude-code@${CLAUDE_CLI}" \
 && mkdir -p /repo
ENV DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_TELEMETRY=1 \
 DISABLE_ERROR_REPORTING=1 DO_NOT_TRACK=1 CODEX_DISABLE_TELEMETRY=1 OTEL_SDK_DISABLED=true
USER 10001:10001
WORKDIR /repo
ENTRYPOINT ["/sbin/tini", "--", "node", "--disable-warning=ExperimentalWarning", "--experimental-strip-types", "/opt/agent/container-entry.ts", "agent"]

FROM agent AS g5-agent
COPY src/execution/internal/supervisor.ts /opt/g5/supervisor.ts
ENTRYPOINT ["node", "--disable-warning=ExperimentalWarning", "--experimental-strip-types", "/opt/g5/supervisor.ts"]

# G5 / V2-017 stop fixture. A peer stage from the pinned base; it shares no G2 layer content and
# is never the default target. Run it with docker --init so the supervisor sits under an init.
FROM ${NODE_BASE} AS g5-stop
RUN addgroup -g 10001 agent && adduser -D -u 10001 -G agent agent
COPY src/execution/internal/supervisor.ts /opt/g5/supervisor.ts
COPY test/integration/fixtures/g5-workload.ts /opt/g5-fixture/g5-workload.ts
COPY test/fixtures/codex-0.167.2-exec-json-sample.jsonl /opt/g5-fixture/codex-sample.jsonl
USER 10001:10001
ENTRYPOINT ["node", "--disable-warning=ExperimentalWarning", "--experimental-strip-types", "/opt/g5/supervisor.ts"]

FROM egress AS stub
COPY src/launcher/egress.ts src/launcher/pins.ts src/launcher/claude-token.ts /src/launcher/
COPY test/fixtures/codex-0.167.2-exec-json-sample.jsonl /test/fixtures/
COPY test/reasoning/stub-agent.ts test/reasoning/codex-sample.ts /test/reasoning/
ENTRYPOINT ["node", "--disable-warning=ExperimentalWarning", "--experimental-strip-types", "/test/reasoning/stub-agent.ts"]
