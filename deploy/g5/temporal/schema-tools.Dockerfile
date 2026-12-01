ARG TEMPORAL_SCHEMA_IMAGE
FROM ${TEMPORAL_SCHEMA_IMAGE}
USER root
RUN apk add --no-cache postgresql17-client
USER temporal
