# Protecting personal and payment data

Personal data and payment data carry legal duties as well as security risk. Each section names the UESH rule it
supports.

## Personal data (SEC-PII-001)
- **Collect less.** Every field needs a purpose. Do not store what a feature does not use, and delete what is no
  longer needed on a schedule.
- **Protect it.** TLS everywhere; encryption at rest for databases, backups and object storage; access limited by
  role and logged.
- **Keep it out of side channels.** No personal data in logs, URLs, analytics events, error reports or test
  fixtures. Use synthetic data for development and tests.
- **Support the person's rights.** Be able to export and delete one person's data, including from caches, search
  indexes and backups within the retention period.
- **Record where it goes.** Keep a list of systems and processors that receive personal data.

These map to data minimisation, storage limitation, security of processing and the right to erasure in the GDPR,
and to the data protection chapter of OWASP ASVS.

## Payment card data (SEC-PAY-001)
The safest card data is the card data you never touch:

1. Collect card details only in your payment provider's hosted fields, payment page or mobile SDK, so card
   numbers go straight to the provider.
2. Store only the provider's token or customer ID, the card brand and the last four digits.
3. Never store, log or send to analytics a full card number or a security code (CVV/CVC). Security codes may
   not be kept after authorisation at all under PCI DSS.
4. Verify every payment webhook by its signature and process it idempotently, using the provider's event ID.
5. Decide amounts and currencies on the server; never trust a price sent by the client.

```python
# bad
card_number = Column(String(19))
# good
provider_customer_id = Column(String(64))
card_last4 = Column(String(4))
```
