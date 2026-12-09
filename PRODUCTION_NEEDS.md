# Production needs

These are operational tasks to complete and verify outside the repository.

## Email and account recovery

- Provision the `noreply@zipcode.rocks` sender in MXroute and obtain its SMTP
  host and credentials. Configure `KEYSTONE_SMTP_HOST`, `KEYSTONE_SMTP_PORT`
  (465 or 587), `KEYSTONE_SMTP_USER`, `KEYSTONE_SMTP_PASSWORD`, and
  `KEYSTONE_MAIL_FROM` in the deployment. Store credentials in the deployment's
  secret manager, not in source control.
- Publish and verify the SPF and DKIM records supplied by MXroute for
  `zipcode.rocks`, and configure an appropriate DMARC policy. Check existing
  records before changing them so other legitimate senders continue to work.
- Permit outbound connections to the selected MXroute SMTP port and verify
  TLS certificate validation and authenticated delivery.
- Send a test message and a real invitation to a test mailbox; confirm delivery,
  complete password setup, and verify sign-in. Also exercise password recovery
  and check the outbox and resend procedure when delivery fails.
- Monitor email delivery failures and establish a procedure for rotating SMTP
  credentials and responding to compromised or unavailable mail service.

## Service and data

- Configure `KEYSTONE_ISSUER` to the public HTTPS URL and terminate TLS at a
  trusted proxy. Ensure the proxy and deployment expose only intended ports.
- Verify rate-limit behavior with the actual proxy topology. If Keystone sees
  only the proxy's address, users share the per-IP limit; do not rely on
  untrusted forwarding headers to distinguish clients.
- Persist `/data`, protect the SQLite database and signing key, and regularly
  test backups and restoration. Plan schema upgrades and a rollback procedure
  before deployment.
- Provision the initial super admin securely, then remove bootstrap credentials
  from the deployment environment. Keep the system clock synchronized so
  session and email-token expiry behave correctly.
