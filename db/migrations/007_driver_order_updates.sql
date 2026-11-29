-- 007_driver_order_updates.sql
-- Allow drivers to correct fulfillment details while an order is PLACED.
-- Apply once to the existing Team09_DB schema before deploying the matching
-- application version.

USE Team09_DB;

ALTER TABLE purchase_order
  ADD COLUMN shipping_address VARCHAR(400) NULL AFTER total_usd,
  ADD COLUMN delivery_instructions VARCHAR(500) NULL
    AFTER shipping_address;
