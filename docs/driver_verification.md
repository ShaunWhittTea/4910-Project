# Driver Experience Verification

Use this checklist to prepare and demonstrate driver stories consistently.
The supplied fixture uses only `.test` addresses and invented names, phone
numbers, addresses, products, balances, and orders.

## Prepare the environment

1. Create or select a disposable MySQL development database.
2. Apply `Team09_DB.sql` for a new database. For an existing database, apply
   each outstanding file in `db/migrations` in numeric order through `007`.
3. Load `db/fixtures/driver_test_data.sql` into the disposable database.
4. Configure the local `.env` with the development database connection and a
   non-production `SECRET_KEY`.
5. Start the Flask application with `flask --app app run`.

Test driver:

- Email: `drivertest@example.test`
- Password: `DriverDemo!2026!`

## Automated verification

Run the complete test suite before manual verification:

```text
python -m unittest discover -s tests -v
```

The GitHub Actions workflow runs this command automatically for pushes and
pull requests.

## Manual verification

1. Sign in as the test driver. Confirm the dashboard shows two sponsor
   memberships with separate point balances.
2. Switch sponsors. Confirm the dashboard balance and catalog change to the
   selected sponsor.
3. Open **My Profile**. Confirm account status, memberships, and balances are
   read-only while personal and shipping information remains editable.
4. Open **My Point History**. Confirm additions and deductions show the
   sponsor and resulting balance.
5. Open **Alerts**. Confirm sponsor-removal alerts are marked required and
   cannot be disabled. Disable point or order-summary alerts, save, reload,
   and confirm the optional preference persists.
6. Open **My Purchases**. Confirm Placed, Shipped, and Delivered examples
   appear and that search, status, and date filters work.
7. Open the Placed order. Update its shipping address or delivery
   instructions and confirm the new values persist. Confirm Shipped and
   Delivered orders do not show an update form.
8. Purchase an affordable catalog item. Confirm the order, point deduction,
   point-history entry, and enabled alerts. Cancel the new Placed order and
   confirm the points are refunded.
9. Have a sponsor remove the driver from one membership. Confirm the other
   membership remains active and a mandatory sponsor-removal alert appears.
10. Sign out, then request a protected driver URL directly. Confirm the
    application redirects to the driver sign-in page.

## Production checks

After deployment, verify `/health/live` and `/health/ready` return an `ok`
status. Operational request logs should be JSON records in the application log
stream. User-action audit records remain in the separate `audit_log` table.
