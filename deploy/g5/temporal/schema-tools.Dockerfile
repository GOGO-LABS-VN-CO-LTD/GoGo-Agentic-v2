FROM temporalio/admin-tools:1.32.2@sha256:4a95866efba29d7e17ab012df5232795e8b0ad0f7d5f9d1ec4df321f7792a754 AS admin
RUN cp -L "$(command -v temporal-sql-tool)" /tmp/temporal-sql-tool

FROM pgvector/pgvector:0.8.1-pg17@sha256:3e8b3adfd27b5707128f60956f62a793c3c9326ea8cfaf0eab7adccb5d700b21
COPY --from=admin /tmp/temporal-sql-tool /usr/local/bin/temporal-sql-tool
COPY --from=admin /etc/temporal/schema/postgresql/ /etc/temporal/schema/postgresql/
USER postgres
RUN set -eu; \
    test "$(id -u)" -ne 0; \
    psql --version; \
    temporal-sql-tool --help >/dev/null; \
    for tree in temporal visibility; do \
        dir="/etc/temporal/schema/postgresql/v12/$tree/versioned"; \
        set -- "$dir"/v*/manifest.json; \
        test -r "$1"; \
        unreadable=$(find "$dir" ! -readable -print -quit); \
        test -z "$unreadable"; \
    done
