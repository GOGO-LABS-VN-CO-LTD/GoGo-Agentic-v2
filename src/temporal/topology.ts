// Pin the persistence-compatible server and its schema tool together.
export const TEMPORAL_SERVER_IMAGE = 'temporalio/server:1.32.2@sha256:7bf69188a6232fea14869b9cef3d94aa82a1601d99517f7e86c71f22da4e0670';
export const TEMPORAL_SCHEMA_IMAGE = 'temporalio/admin-tools:1.32.2@sha256:4a95866efba29d7e17ab012df5232795e8b0ad0f7d5f9d1ec4df321f7792a754';
export const PERSISTENCE_DB = 'temporal_persistence';
export const VISIBILITY_DB = 'temporal_visibility';
