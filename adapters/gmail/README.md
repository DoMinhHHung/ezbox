# Gmail SMTP adapter

This package is the first real provider for the existing BeeBox semantic capability:

```text
beebox.email.sender
```

It is intentionally Gmail-specific. It is not a generic SMTP abstraction or provider-selection contract.

## Provider profile

```text
provider       = Gmail SMTP
server         = smtp.gmail.com
port           = 587
transport      = mandatory STARTTLS
sender         = authenticated Google account
SMTP MAIL FROM = authenticated Google account
From header    = authenticated Google account
authentication = full Google account address + Google App Password
```

The adapter verifies the TLS certificate for `smtp.gmail.com` and requires TLS 1.2 or newer. It does not expose production options for another host, port, TLS mode, certificate-verification bypass, sender alias, Reply-To address, or authentication mechanism.

## Configuration boundary

The current internal/unfrozen constructor accepts only provider infrastructure configuration equivalent to:

```go
Config{
    Account:     "sender@example.com",
    AppPassword: "provider-secret",
    Timeout:     30 * time.Second,
}
```

The App Password is provider credential material. Keep it outside source DSL declarations and outside the Canonical Manifest/IR. Do not log it, include it in telemetry, or commit it to repository files.

Google App Password availability depends on Google Account security policy. App Passwords require 2-Step Verification and may be unavailable for some managed, security-key-only, or Advanced Protection configurations.

Runtime provider resolution/config wiring is not implemented by this adapter slice. Tests and internal code construct the adapter directly.

## Submission semantics

The adapter submits the `Recipient`, `Subject`, and plain-text `Body` already produced by maintained BeeBox behavior. It does not create OTPs, choose TTLs, manage verification state, or mutate identity fields.

Success means Gmail SMTP accepted the completed SMTP `DATA` command. It does **not** mean:

- the recipient inbox received the message;
- spam filtering did not intervene;
- exactly-once delivery;
- guaranteed delivery.

Once SMTP `DATA` acceptance is confirmed, later `QUIT` or connection-cleanup failure does not turn the accepted submission into a BeeBox submission failure.

If the connection is lost after message bytes are transmitted but before DATA acceptance is confirmed, the adapter returns an error and does not retry automatically. Blind retry at that boundary could duplicate an already-accepted OTP email.

## Scope intentionally not included

This adapter does not implement:

- port 465 implicit TLS;
- OAuth2;
- Google Workspace SMTP relay;
- generic SMTP hosts/ports/TLS modes;
- arbitrary From aliases or Reply-To policy;
- HTML, attachments, templates, or multipart composition;
- retry, outbox, queue, worker, DLQ, or delivery recovery;
- Runtime provider registry/resolution.

A generic SMTP provider should be designed later only after another concrete provider reveals what behavior is genuinely reusable.

## Tests

Ordinary tests use an in-process SMTP protocol server with a test-only TLS certificate/root. They exercise the real SMTP conversation without real Gmail credentials and without disabling production certificate verification.

No live Gmail credential or GitHub Actions secret is required for normal CI. This slice does not add an automatic live Gmail smoke test.
