# Good Driver Incentive Program

## Automated tests

Install the dependencies from `requirements.txt`, then run:

```text
python -m unittest discover -s tests -v
```

GitHub Actions runs the same suite for every push and pull request.

## Driver verification

See `docs/driver_verification.md` for the representative test account,
database fixture, automated test command, and manual verification checklist.

## Production monitoring

- `GET /health/live` checks that the web process is responding.
- `GET /health/ready` checks that the application can reach its database.
- Operational request events are written as JSON to the application log
  stream and are separate from the user-action records in `audit_log`.

Deployments that include editable order fulfillment details must apply
`db/migrations/007_driver_order_updates.sql` before restarting the app.
