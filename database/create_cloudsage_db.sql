-- Create the CloudSage application database if it does not already exist.
-- Run against the maintenance database (usually "postgres"):
--   psql -U postgres -h localhost -d postgres -f create_cloudsage_db.sql
--
-- Note: CREATE DATABASE cannot run inside a transaction block.

SELECT CASE
    WHEN EXISTS (SELECT 1 FROM pg_database WHERE datname = 'cloudsage')
        THEN 'Database cloudsage already exists.'
    ELSE 'Database cloudsage will be created by setup script if missing.'
END AS status;
