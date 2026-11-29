-- Representative, non-private driver data for local/manual verification.
-- Run only in a disposable development or test Team09_DB database after all
-- migrations through 007 have been applied.
--
-- Driver login: drivertest@example.test / DriverDemo!2026!

USE Team09_DB;

INSERT INTO sponsor_org
    (name, contact_email, phone, point_dollar_value, status)
VALUES
    ('Test Trucking Company', 'sponsor@example.test', '555-0100', 0.0100,
     'ACTIVE'),
    ('Road Rewards Test', 'rewards@example.test', '555-0101', 0.0100,
     'ACTIVE')
ON DUPLICATE KEY UPDATE
    contact_email = VALUES(contact_email),
    phone = VALUES(phone),
    point_dollar_value = VALUES(point_dollar_value),
    status = 'ACTIVE';

SET @primary_sponsor_id = (
  SELECT sponsor_org_id FROM sponsor_org
  WHERE name = 'Test Trucking Company'
);
SET @secondary_sponsor_id = (
  SELECT sponsor_org_id FROM sponsor_org
  WHERE name = 'Road Rewards Test'
);

INSERT INTO app_user
    (role, email, password_hash, first_name, last_name, phone, status,
     sponsor_org_id)
VALUES
    ('DRIVER', 'drivertest@example.test',
     'scrypt:32768:8:1$zQBVE9vNAHpMoh0A$b13c146387de164d84bf73f6f602b673101e7c024bcf9008b5513d611895236aea176b79c34117a188ab2bd72af7366c2975c734cd038caf0690effc5f134e98',
     'Manual', 'Test Driver', '555-0109', 'ACTIVE', NULL)
ON DUPLICATE KEY UPDATE
    password_hash = VALUES(password_hash),
    first_name = VALUES(first_name),
    last_name = VALUES(last_name),
    phone = VALUES(phone),
    status = 'ACTIVE';

SET @driver_user_id = (
  SELECT user_id FROM app_user
  WHERE email = 'drivertest@example.test'
);

-- Clear only this test driver's transactional data so reruns are predictable.
DELETE ol FROM order_line AS ol
JOIN purchase_order AS po ON po.order_id = ol.order_id
WHERE po.driver_user_id = @driver_user_id;
DELETE FROM purchase_order WHERE driver_user_id = @driver_user_id;
DELETE FROM driver_notification WHERE driver_user_id = @driver_user_id;
DELETE FROM point_change WHERE driver_user_id = @driver_user_id;
DELETE FROM driver_application WHERE driver_user_id = @driver_user_id;
DELETE FROM driver_sponsor_membership WHERE driver_user_id = @driver_user_id;
DELETE FROM driver_profile WHERE user_id = @driver_user_id;

INSERT INTO driver_profile
    (user_id, sponsor_org_id, point_balance, shipping_address,
     point_alerts_enabled, order_alerts_enabled)
VALUES
    (@driver_user_id, @primary_sponsor_id, 10103,
     '100 Test Route, Clemson, SC 29631', TRUE, TRUE);

INSERT INTO driver_sponsor_membership
    (driver_user_id, sponsor_org_id, status, point_balance)
VALUES
    (@driver_user_id, @primary_sponsor_id, 'ACTIVE', 10103),
    (@driver_user_id, @secondary_sponsor_id, 'ACTIVE', 3500);

INSERT INTO point_change
    (driver_user_id, sponsor_org_id, actor_user_id, points, reason)
VALUES
    (@driver_user_id, @primary_sponsor_id, NULL, 20000,
     'Representative test starting balance'),
    (@driver_user_id, @primary_sponsor_id, @driver_user_id, -2499,
     'Representative test placed order'),
    (@driver_user_id, @primary_sponsor_id, @driver_user_id, -1899,
     'Representative test shipped order'),
    (@driver_user_id, @primary_sponsor_id, @driver_user_id, -5499,
     'Representative test delivered order'),
    (@driver_user_id, @secondary_sponsor_id, NULL, 3500,
     'Representative secondary sponsor balance');

INSERT INTO catalog_item
    (sponsor_org_id, external_product_id, title, description, price_usd,
     active)
VALUES
    (@primary_sponsor_id, 'TEST-THERMOS', 'Insulated Test Thermos',
     'Representative item for purchase and cancellation tests.', 24.99,
     TRUE),
    (@primary_sponsor_id, 'TEST-FLASHLIGHT', 'Rechargeable Test Flashlight',
     'Representative item for shipped-order tests.', 18.99, TRUE),
    (@primary_sponsor_id, 'TEST-BACKPACK', 'Heavy-Duty Test Backpack',
     'Representative item for delivered-order tests.', 54.99, TRUE),
    (@secondary_sponsor_id, 'TEST-ROAD-KIT', 'Road Rewards Test Kit',
     'Representative item for sponsor switching tests.', 15.00, TRUE)
ON DUPLICATE KEY UPDATE
    title = VALUES(title),
    description = VALUES(description),
    price_usd = VALUES(price_usd),
    active = TRUE;

INSERT INTO purchase_order
    (driver_user_id, sponsor_org_id, placed_by_user_id, status,
     total_points, total_usd, shipping_address, delivery_instructions)
VALUES
    (@driver_user_id, @primary_sponsor_id, @driver_user_id, 'PLACED',
     2499, 24.99, '100 Test Route, Clemson, SC 29631',
     'Leave at the test receiving desk.');
SET @placed_order_id = LAST_INSERT_ID();

INSERT INTO purchase_order
    (driver_user_id, sponsor_org_id, placed_by_user_id, status,
     total_points, total_usd, shipping_address)
VALUES
    (@driver_user_id, @primary_sponsor_id, @driver_user_id, 'SHIPPED',
     1899, 18.99, '100 Test Route, Clemson, SC 29631');
SET @shipped_order_id = LAST_INSERT_ID();

INSERT INTO purchase_order
    (driver_user_id, sponsor_org_id, placed_by_user_id, status,
     total_points, total_usd, shipping_address)
VALUES
    (@driver_user_id, @primary_sponsor_id, @driver_user_id, 'DELIVERED',
     5499, 54.99, '100 Test Route, Clemson, SC 29631');
SET @delivered_order_id = LAST_INSERT_ID();

INSERT INTO order_line
    (order_id, external_product_id, title, quantity, unit_price_usd,
     unit_points)
VALUES
    (@placed_order_id, 'TEST-THERMOS', 'Insulated Test Thermos', 1,
     24.99, 2499),
    (@shipped_order_id, 'TEST-FLASHLIGHT',
     'Rechargeable Test Flashlight', 1, 18.99, 1899),
    (@delivered_order_id, 'TEST-BACKPACK', 'Heavy-Duty Test Backpack', 1,
     54.99, 5499);

INSERT INTO driver_notification
    (driver_user_id, sponsor_org_id, notification_type, title, message)
VALUES
    (@driver_user_id, @primary_sponsor_id, 'POINT_CHANGE',
     'Representative point alert',
     'Test points were added to the primary sponsor balance.'),
    (@driver_user_id, @primary_sponsor_id, 'ORDER_SUMMARY',
     'Representative order alert',
     'A representative placed order is ready for verification.');
