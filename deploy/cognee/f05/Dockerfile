# #576 B1 F-05: derived Cognee image with the admission gate, the C/E hooks and the recorder, plus the collector.
# Build context: deploy/cognee/f05. Every RUN that checks something fails the build on mismatch; the CI build is
# where the entry map is proved against the pinned image (it was mapped from the 1.6.10 sdist, not from a pull).
# #580: no `# syntax=` line. The bundled frontend of the locked engine parses this file, so the offline guest never
# resolves a frontend image; tools/trusted-admission/guest-image/lock.ts refuses the directive and any FROM that is
# not <repo>:<tag>@sha256:<digest>. Build only through `run-oracle.sh build` (no cache, no pull, no network).

FROM cognee/cognee:1.6.10@sha256:b000b272e7216d55e8e961b1badf8961d9f978d5d84b20e69a7757bac21d6906 AS gate
USER root
COPY --chown=root:root --chmod=0444 entrypoints.json retrieval.patch token-vectors.json /opt/gogo-f05/
COPY --chown=root:root --chmod=0444 verify_entrypoints.py verify_token_test.py routes_test.py recorder_test.py gate_test.py \
  /opt/gogo-f05/
# 1. The image holds exactly the mapped upstream sources, at the mapped lines (and identical mirror copies, if any).
RUN python -I -B /opt/gogo-f05/verify_entrypoints.py pristine /opt/gogo-f05/entrypoints.json /app
# 2. Apply the hooks with no fuzz, in the import root and in any mirror copy, so no unpatched fallback remains.
RUN set -eu; \
    cd /app && git apply --verbose -p1 /opt/gogo-f05/retrieval.patch; \
    mirror=/app/.venv/lib/python3.12/site-packages; \
    present=0; for f in cognee/modules/search/methods/search.py cognee/modules/search/methods/get_retriever_output.py \
      cognee_db_workers/harness.py cognee/infrastructure/databases/graph/ladybug/adapter.py; do \
      if [ -e "$mirror/$f" ]; then present=$((present + 1)); fi; done; \
    if [ "$present" -eq 4 ]; then cd "$mirror" && git apply --verbose -p1 /opt/gogo-f05/retrieval.patch; \
    elif [ "$present" -ne 0 ]; then echo "F05: partial mirror copy" >&2; exit 1; fi
COPY --chown=root:root --chmod=0444 gate.py recorder.py verify_token.py routes.py /app/gogo_f05/
# BuildKit 0.21+ (Docker 29 in the admission guest; not 28.0.4 on GitHub-hosted runners) applies COPY --chmod to the
# destination directory too (moby/buildkit#5943), so both directories above can arrive 0444: root imports through
# them, the image user cannot. The directories are set here, after their last COPY; the files stay 0444.
RUN set -eu; chmod 0755 /opt/gogo-f05 /app/gogo_f05; : > /app/gogo_f05/__init__.py; chmod 0444 /app/gogo_f05/__init__.py; \
    python -I -B /opt/gogo-f05/verify_entrypoints.py patched /opt/gogo-f05/entrypoints.json /app; \
    python -B /opt/gogo-f05/verify_entrypoints.py imports /opt/gogo-f05/entrypoints.json; \
    cp /opt/gogo-f05/token-vectors.json /opt/gogo-f05/verify_token_test.py /app/gogo_f05/; \
    python -I -B /app/gogo_f05/verify_token_test.py; \
    cp /opt/gogo-f05/routes_test.py /opt/gogo-f05/recorder_test.py /opt/gogo-f05/gate_test.py /app/gogo_f05/; \
    python -I -B /app/gogo_f05/routes_test.py; python -I -B /app/gogo_f05/recorder_test.py; \
    python -I -B /app/gogo_f05/gate_test.py; \
    rm /app/gogo_f05/token-vectors.json /app/gogo_f05/verify_token_test.py /app/gogo_f05/routes_test.py \
      /app/gogo_f05/recorder_test.py /app/gogo_f05/gate_test.py; \
    python -B -c "import gogo_f05.gate, gogo_f05.recorder, cognee.modules.search.methods.search"
USER cognee
ENV PYTHONDONTWRITEBYTECODE=1
# The runtime user, not root, imports the gate and reads its entry map: a directory it cannot traverse fails the build.
RUN python -B -c "import gogo_f05.gate, gogo_f05.recorder; open('/opt/gogo-f05/entrypoints.json', 'rb').close(); \
    print('F05 runtime user: gate imports ok')"
# The gate is the only server. The upstream HTTP healthcheck has no plain-HTTP listener to reach any more.
HEALTHCHECK NONE
ENTRYPOINT ["python", "-c", "import sys; from gogo_f05.gate import main; sys.exit(main())"]

# Collector: separate image, separate UID (2000), group 1000 only to let the Cognee UID connect to its socket.
FROM python:3.12-slim-bookworm@sha256:782412e85d0f0984994c290652577d4018aff08145c85b262bb63dc0c7522254 AS collector
RUN set -eu; groupadd --system --gid 1000 cognee; groupadd --system --gid 2000 f05; \
    useradd --system --uid 2000 --gid f05 --groups cognee --no-create-home --shell /usr/sbin/nologin f05; \
    install -d -o 2000 -g 1000 -m 0750 /run/f05; install -d -o 2000 -g 2000 -m 0750 /var/log/f05
COPY --chown=root:root --chmod=0444 collector.py /opt/gogo-f05/collector.py
# Same BuildKit behaviour: the COPY above creates /opt/gogo-f05 with the file's mode.
RUN chmod 0755 /opt/gogo-f05
USER 2000:1000
ENV PYTHONDONTWRITEBYTECODE=1
RUN python -I -c "open('/opt/gogo-f05/collector.py', 'rb').close(); print('F05 runtime user: collector readable ok')"
ENTRYPOINT ["python", "-I", "/opt/gogo-f05/collector.py"]
