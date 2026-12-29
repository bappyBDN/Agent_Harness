# Business logic and approval workflows

## Segregation of duties (SEC-BIZ-001)
An approval chain only means something if different people hold each step. Enforce this on the server when
the chain is set and again when each step is approved:

```python
def assign_approvers(record, reviewer, recommender, approver):
    chain = [reviewer, recommender, approver]
    if record.created_by in chain:
        raise PermissionError("the initiator cannot review, recommend or approve their own submission")
    if len(set(chain)) != len(chain):
        raise PermissionError("each step needs a different person")
```

Check delegation too: a delegate acting for the initiator is the initiator.

## Approved means locked (SEC-BIZ-002)
Once a record is approved, the fields the approver signed off (amounts, targets, savings, dates, parties) are
read-only. A change to any of them sets the status back to draft or pending and clears earlier approvals:

```python
LOCKED = {"target", "savings", "start_date", "end_date", "supplier_id"}

def update(record, changes, actor):
    if record.status == "approved" and LOCKED & changes.keys():
        record.status = "pending_review"
        record.approvals.clear()
    apply(record, changes, actor)
```

An audit log entry records that something changed; it does not stop the change from taking effect.

## Evidence: workflow tests
These rules depend on your domain, so no pattern scan can prove them. Write negative tests (an initiator trying
to approve their own record; an edit after approval that must reset the status), declare them in
`harness.yaml` under `test_suites` as `segregation-of-duties` and `approval-immutability`, and the rules show as
verified. Until then they are reported as unverified, never as passed.
